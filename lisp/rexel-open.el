;;; rexel-open.el --- Open what `rex open' sends, in Emacs -*- lexical-binding: t; -*-

;; Copyright (c) 2026 Daniel Kraus <daniel@kraus.my>
;; SPDX-License-Identifier: GPL-3.0-or-later

;; This file is NOT part of GNU Emacs.

;;; Commentary:

;; `rex open URL-OR-FILE', run in a Rex terminal, asks the app the person
;; uses to open a URL, or a file of the server's machine, on its own
;; machine.  The server passes the request to the app as the client
;; action client.url.open, with the URL, or the file as a file:// URL,
;; and the block it was typed in.  rexel is such an app while
;; `rexel-show-prompts' makes its hello say so.
;;
;; A web link opens with `browse-url' in the block's buffer, so a link to
;; localhost goes through a port forward, as a link clicked there does.
;; A file of this machine's server is visited.  A file on another machine
;; is visited under the TRAMP prefix of its server, see
;; `rexel-tramp-hosts', or else downloaded and visited.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'url-parse)
(require 'url-util)

(defvar rexel--conn)
(declare-function rexel--request "rexel" (conn method payload &optional callback))
(declare-function rexel--ready-p "rexel" (conn))
(declare-function rexel--conn-host "rexel" (cl-x) t)
(declare-function rexel--conn-prefix "rexel" (conn))
(declare-function rexel--prompt-later "rexel" (function))
(declare-function rexel-block-buffer "rexel" (block-id))
(declare-function rexel--download "rexel-transfer" (path file &optional callback))

(defcustom rexel-open-function #'rexel-open-url
  "Function that opens a URL sent with `rex open', or nil to refuse them.
It is called in the buffer of the block that `rex open' ran in, or in
some buffer when that block is not shown in Emacs, with the URL and
the control connection it came on.  A file comes as a file:// URL with
its path on the block's machine."
  :type '(choice (const :tag "Refuse" nil)
                 (function-item rexel-open-url)
                 function)
  :group 'rexel)

(defun rexel--perform-requested (conn payload)
  "Perform the client action that the client_perform_requested PAYLOAD asks.
It came on CONN.  Answer it with client.reply."
  (let ((call-id (alist-get 'call_id payload))
        (action (alist-get 'action payload)))
    (if (not (and (equal action "client.url.open") rexel-open-function))
        (rexel--perform-reply conn call-id nil "not_supported"
                              (format "rexel does not perform %s" action))
      (let ((url (alist-get 'url (alist-get 'args payload)))
            (buffer (rexel-block-buffer (alist-get 'block_id payload))))
        ;; Opening may prompt, as TRAMP does, which a message handler
        ;; must not.
        (rexel--prompt-later
         (lambda ()
           (condition-case err
               (with-current-buffer (if (buffer-live-p buffer) buffer
                                      (current-buffer))
                 (funcall rexel-open-function url conn)
                 (rexel--perform-reply conn call-id nil))
             (quit (rexel--perform-reply conn call-id nil "refused" "Cancelled"))
             (error
              (rexel--perform-reply conn call-id nil "internal"
                                    (error-message-string err))
              (message "rexel: rex open %s: %s" url
                       (error-message-string err))))))))))

(defun rexel--perform-reply (conn call-id result &optional code message)
  "Answer the client action CALL-ID on CONN with RESULT.
With CODE, answer with an error of that code and MESSAGE instead."
  (when (rexel--ready-p conn)
    (rexel--request conn "client.reply"
                    `((call_id . ,call-id)
                      ,@(if code
                            `((error . ((code . ,code) (message . ,message))))
                          `((result . ,result))))
                    #'ignore)))

(defun rexel--open-file-path (url)
  "Return the path in the file:// URL, as the server's machine writes it."
  (let ((path (url-unhex-string (url-filename (url-generic-parse-url url)) t)))
    (decode-coding-string path 'utf-8)))

(defun rexel-open-url (url conn)
  "Open URL, sent by `rex open' on CONN's server; see `rexel-open-function'."
  (if (not (string-prefix-p "file:" url))
      (browse-url url)
    (let* ((path (rexel--open-file-path url))
           (prefix (and (rexel--conn-host conn) (rexel--conn-prefix conn))))
      (cond
       ((not (rexel--conn-host conn))
        ;; This machine's server: the file is here.
        (pop-to-buffer (find-file-noselect
                        (if (string-match-p "\\`/[A-Za-z]:" path)
                            (substring path 1)
                          path))))
       (prefix
        (pop-to-buffer (find-file-noselect (concat prefix path))))
       ((eq rexel--conn conn)
        ;; The server reads /C:/x as C:\x, so the path goes unchanged.
        (let ((file (expand-file-name (file-name-nondirectory path)
                                      (make-temp-file "rexel-open-" t))))
          (rexel--download path file
                           (lambda (file)
                             (rexel--prompt-later
                              (lambda ()
                                (pop-to-buffer (find-file-noselect file))))))
          (message "rexel: downloading %s" path)))
       (t (error "The block is not shown in Emacs, and `rexel-tramp-hosts' \
names no TRAMP prefix for %s" (rexel--conn-host conn)))))))

(provide 'rexel-open)
;;; rexel-open.el ends here
