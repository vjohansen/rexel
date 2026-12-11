;;; rexel-prompt.el --- Rex prompts in the minibuffer -*- lexical-binding: t; -*-

;; Copyright (c) 2026 Daniel Kraus <daniel@kraus.my>
;; SPDX-License-Identifier: GPL-3.0-or-later

;; This file is NOT part of GNU Emacs.

;;; Commentary:

;; An action in a Rex server's configuration file can ask the person a
;; question with rex.ui.input or rex.ui.pick.  The server sends the
;; question to every connected app as a client_prompt_requested event,
;; and the first answer, given with client.reply, wins.  This file shows
;; such a question in the minibuffer: an input prompt with
;; `read-string', a pick with `completing-read', or with
;; `completing-read-multiple' when it allows several items.
;;
;; A prompt that ends without this client's answer, because another
;; client answered it, the action gave up or its time ran out, closes
;; the minibuffer it is shown in.  Prompts arriving while the minibuffer
;; is in use wait until it is free.
;;
;; The server sends prompts only to clients that say they are apps, so
;; `rexel-show-prompts' makes rexel's hello say so.

;;; Code:

(require 'cl-lib)
(require 'subr-x)

(declare-function rexel--request "rexel" (conn method payload &optional callback))
(declare-function rexel--ready-p "rexel" (conn))
(declare-function rexel--conn-name "rexel" (conn))
(declare-function rexel--error-string "rexel" (err))

(defcustom rexel-show-prompts t
  "Whether to answer the questions of Rex actions in the minibuffer.
A Rex action asks with rex.ui.input or rex.ui.pick, and the server sends
the question only to clients that call themselves apps.  When this is
non-nil, rexel does, which also makes it a client the rex command line
may pick by default: with two apps connected, such as Rex.app and Emacs,
a command that targets \"the app\" needs its client named.  A change
takes effect on the next connection to a server."
  :type 'boolean
  :group 'rexel)

(defcustom rexel-prompt-function #'rexel-prompt-minibuffer
  "Function that puts a Rex prompt to the person and returns the answer.
It is called with the prompt object of a client_prompt_requested event,
an alist, and a string naming the action and server.  It returns the
result for client.reply: ((text . STRING)), ((ids . VECTOR)) or
\((cancelled . t)).  Quitting counts as a cancel.  It may return the
symbol `not-supported' for a kind of prompt it cannot show."
  :type 'function
  :group 'rexel)

(defcustom rexel-prompt-icons
  '(("document" . "📄") ("folder" . "📁") ("branch" . "⑂")
    ("terminal" . "▶") ("code" . "⟨⟩") ("server" . "🖥") ("database" . "🛢")
    ("package" . "📦") ("globe" . "🌐") ("link" . "🔗") ("person" . "👤")
    ("tag" . "🏷") ("clock" . "🕒") ("star" . "★") ("gear" . "⚙")
    ("plus" . "+"))
  "Strings shown before the items of a pick, by the icon name Rex gives.
An item with an icon not listed here gets a bullet."
  :type '(alist :key-type string :value-type string)
  :group 'rexel)

(defvar rexel--prompt-queue nil
  "Prompts waiting to be shown, oldest first.
Each is a list (CONN CALL-ID EVENT-PAYLOAD DEADLINE).")

(defvar rexel--prompt-current nil
  "The (CONN . CALL-ID) of the prompt being shown, or nil.")

(defvar rexel--prompt-timer nil
  "Timer of the next `rexel--prompt-run', or nil.")

(defun rexel--prompt-requested (conn payload)
  "Queue the prompt of the client_prompt_requested PAYLOAD from CONN."
  (let ((call-id (alist-get 'call_id payload)))
    (if (not rexel-show-prompts)
        (rexel--prompt-reply conn call-id nil
                             '((code . "not_supported")
                               (message . "rexel shows no prompts")))
      (setq rexel--prompt-queue
            (append rexel--prompt-queue
                    (list (list conn call-id payload
                                (+ (float-time)
                                   (/ (or (alist-get 'timeout_ms payload) 300000)
                                      1000.0))))))
      (rexel--prompt-schedule 0))))

(defun rexel--prompt-ended (conn payload)
  "Close the prompt that the client_prompt_ended PAYLOAD from CONN ends."
  (let ((call-id (alist-get 'call_id payload)))
    (setq rexel--prompt-queue
          (cl-remove-if (lambda (p) (and (eq (car p) conn) (equal (cadr p) call-id)))
                        rexel--prompt-queue))
    (when (equal rexel--prompt-current (cons conn call-id))
      ;; Not from the process filter, which runs inside rexel's own
      ;; bookkeeping; a timer runs in the minibuffer's command loop.
      (run-at-time 0 nil #'rexel--prompt-abort conn call-id
                   (alist-get 'reason payload)))))

(defun rexel--prompt-abort (conn call-id reason)
  "Close the minibuffer of the prompt CALL-ID from CONN, which ended for REASON."
  (when (equal rexel--prompt-current (cons conn call-id))
    (throw 'rexel--prompt-ended reason)))

(defun rexel--prompt-schedule (delay)
  "Run `rexel--prompt-run' in DELAY seconds, unless a run is due already."
  (unless rexel--prompt-timer
    (setq rexel--prompt-timer (run-at-time delay nil #'rexel--prompt-run))))

(defun rexel--prompt-run ()
  "Show the queued prompts one after another, once the minibuffer is free."
  (setq rexel--prompt-timer nil)
  (cond
   ((or rexel--prompt-current (null rexel--prompt-queue)))
   ((or (active-minibuffer-window) (> (recursion-depth) 0))
    (rexel--prompt-schedule 0.5))
   (t
    (while rexel--prompt-queue
      (pcase-let ((`(,conn ,call-id ,payload ,deadline) (pop rexel--prompt-queue)))
        (when (and (rexel--ready-p conn) (< (float-time) deadline))
          (rexel--prompt-show conn call-id payload deadline)))))))

(defun rexel--prompt-show (conn call-id payload deadline)
  "Put the prompt CALL-ID of PAYLOAD from CONN to the person, and reply.
Give up at DEADLINE, a `float-time'."
  (let* ((action (alist-get 'action payload))
         (where (concat (or action "Rex action") " on " (rexel--conn-name conn)))
         (timer (run-at-time (max 0 (- deadline (float-time))) nil
                             #'rexel--prompt-abort conn call-id "timeout"))
         (rexel--prompt-current (cons conn call-id))
         result ended)
    (unwind-protect
        (setq ended
              (catch 'rexel--prompt-ended
                (setq result
                      (condition-case nil
                          (funcall rexel-prompt-function
                                   (alist-get 'prompt payload) where)
                        (quit '((cancelled . t)))))
                nil))
      (cancel-timer timer))
    (cond
     (ended (message "rexel: %s: prompt %s" where
                     (if (equal ended "answered") "answered elsewhere" ended)))
     ((eq result 'not-supported)
      (rexel--prompt-reply conn call-id nil
                           '((code . "not_supported")
                             (message . "rexel cannot show this kind of prompt"))))
     (t (rexel--prompt-reply conn call-id result nil)))))

(defun rexel--prompt-reply (conn call-id result err)
  "Answer the prompt CALL-ID on CONN with RESULT, or with the error ERR."
  (when (rexel--ready-p conn)
    (rexel--request
     conn "client.reply"
     `((call_id . ,call-id)
       ,@(if err `((error . ,err)) `((result . ,result))))
     (lambda (_result e)
       ;; not_found: the prompt ended before the answer reached it.
       (when (and e (not (equal (alist-get 'code e) "not_found")))
         (message "rexel: answering a prompt: %s" (rexel--error-string e)))))))


;;; The minibuffer

(defun rexel--prompt-string (prompt where &optional hint)
  "Return the minibuffer prompt for the Rex PROMPT of WHERE, with HINT."
  (let ((confirm (alist-get 'confirm prompt)))
    (concat (alist-get 'title prompt)
            (propertize (format " (%s%s)" where
                                (if confirm (concat ", RET: " confirm) ""))
                        'face 'shadow)
            (if (and hint (not (string-empty-p hint)))
                (propertize (format " [%s]" hint) 'face 'shadow)
              "")
            ": ")))

(defun rexel-prompt-minibuffer (prompt where)
  "Ask the Rex PROMPT of WHERE in the minibuffer; see `rexel-prompt-function'."
  (pcase (alist-get 'kind prompt)
    ("input"
     `((text . ,(read-string (rexel--prompt-string
                              prompt where (alist-get 'placeholder prompt))
                             (alist-get 'value prompt)))))
    ("pick" (rexel--prompt-pick prompt where))
    (_ 'not-supported)))

(defun rexel--prompt-candidates (items)
  "Return an alist of a unique minibuffer candidate to each of ITEMS."
  (let ((seen (make-hash-table :test #'equal)))
    (mapcar (lambda (item)
              (let* ((title (alist-get 'title item))
                     (cand (if (gethash title seen)
                               (format "%s <%s>" title (alist-get 'id item))
                             title)))
                (puthash cand t seen)
                (cons cand item)))
            items)))

(defun rexel--prompt-affixation (cands)
  "Return the affixation function of the candidate alist CANDS."
  (lambda (strings)
    (mapcar
     (lambda (s)
       (let* ((item (cdr (assoc s cands)))
              (icon (alist-get 'icon item))
              (subtitle (alist-get 'subtitle item))
              (detail (alist-get 'detail item)))
         (list s
               (concat (if icon
                           (or (cdr (assoc icon rexel-prompt-icons)) "•")
                         " ")
                       " ")
               (concat (when subtitle
                         (propertize (concat "  " subtitle)
                                     'face 'completions-annotations))
                       (when detail
                         (propertize (concat "  " detail) 'face 'shadow))))))
     strings)))

(defun rexel--prompt-pick (prompt where)
  "Ask the pick PROMPT of WHERE with `completing-read'."
  (let* ((cands (rexel--prompt-candidates (append (alist-get 'items prompt) nil)))
         (table (lambda (string pred action)
                  (if (eq action 'metadata)
                      `(metadata (category . rexel-prompt-item)
                                 (display-sort-function . identity)
                                 (cycle-sort-function . identity)
                                 (affixation-function
                                  . ,(rexel--prompt-affixation cands)))
                    (complete-with-action action cands string pred))))
         (id-of (lambda (cand) (alist-get 'id (cdr (assoc cand cands))))))
    (if (alist-get 'multiple prompt)
        (let* ((selected (cl-loop for (cand . item) in cands
                                  when (alist-get 'selected item) collect cand))
               (chosen (completing-read-multiple
                        (rexel--prompt-string prompt where "several, comma between")
                        table nil t
                        (and selected (concat (string-join selected ",") ",")))))
          `((ids . ,(vconcat (delq nil (mapcar id-of chosen))))))
      (let* ((other (alist-get 'allow_other prompt))
             (answer (completing-read (rexel--prompt-string prompt where)
                                      table nil (not other))))
        (if-let* ((id (funcall id-of answer)))
            `((ids . ,(vector id)))
          (if (and other (not (string-empty-p answer)))
              `((text . ,answer))
            '((cancelled . t))))))))

(provide 'rexel-prompt)
;;; rexel-prompt.el ends here
