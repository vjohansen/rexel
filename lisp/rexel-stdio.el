;;; rexel-stdio.el --- Rex connections over a process's standard streams -*- lexical-binding: t; -*-

;; SPDX-License-Identifier: GPL-3.0-or-later

;;; Commentary:

;; A connection to a Rex server is a WebSocket over a stream: a Unix
;; socket, a network connection, or, made here, the standard input and
;; output of a process that joins them to the server.  That process is
;; `rex __internal dial-stdio', which Rex's own clients run: on this
;; machine for its server on a named pipe, see rexel-local-stdio.el,
;; and on another through ssh, see rexel-ssh-stdio.el.
;;
;; What the process writes to its standard error is kept, so that a
;; connection that ends, or does not open in time, can say why.  Each
;; kind of connection gives the functions that word it.  rexel.el opens
;; the WebSocket on the process.

;;; Code:

(require 'cl-lib)

(defvar w32-pipe-buffer-size)

(defconst rexel--stdio-pipe-buffer-size (* 256 1024)
  "Minimum pipe buffer size in bytes for stdio connections on Windows.
Windows defaults to a 4 KB pipe when `w32-pipe-buffer-size' is 0,
throttling large terminal snapshots on Emacs 30 and earlier.")

(cl-defun rexel--stdio-connect (name command &key failure timeout-message timeout)
  "Return a process named NAME running COMMAND, a connection to a server.
The WebSocket runs over its standard input and output.  What it writes
to its standard error is kept: FAILURE, called with its exit status and
that text, says why it ended, see `rexel--stdio-ended', and
TIMEOUT-MESSAGE, called with the last line of that text or nil, why it
did not open within TIMEOUT seconds, see `rexel--stdio-timed-out'.
Without TIMEOUT a connection has as long as any other."
  (let* ((stderr (make-pipe-process
                  :name (concat name " stderr") :buffer nil :noquery t :coding 'utf-8
                  :filter (lambda (process text)
                            (let ((all (concat (process-get process :text) text)))
                              (process-put process :text
                                           (substring all (max 0 (- (length all) 2000))))))
                  :sentinel #'ignore))
         (process (condition-case e
                      ;; A 4 KB Windows default pipe throttles large
                      ;; snapshots (e.g. blocks holding Kitty images).
                      (dlet ((w32-pipe-buffer-size
                              (max (or (and (boundp 'w32-pipe-buffer-size)
                                            (integerp w32-pipe-buffer-size)
                                            w32-pipe-buffer-size)
                                       0)
                                   rexel--stdio-pipe-buffer-size)))
                        (make-process
                         :name name :buffer nil :noquery t :coding 'binary
                         :connection-type 'pipe :stderr stderr :command command))
                    (error (delete-process stderr)
                           (signal (car e) (cdr e))))))
    (process-put process :stdio t)
    (process-put process :stdio-stderr stderr)
    (process-put process :stdio-failure-function failure)
    (process-put process :stdio-timeout-function timeout-message)
    (process-put process :stdio-timeout timeout)
    process))

(defun rexel--stdio-process-p (process)
  "Return non-nil if the connection PROCESS is a process's standard streams."
  (process-get process :stdio))

(defun rexel--stdio-deleted-p (change)
  "Return non-nil if the sentinel's CHANGE says rexel deleted the connection.
A network connection says \"deleted\", and a process \"killed\", as it
would for a SIGKILL from elsewhere."
  (member change '("deleted\n" "killed\n")))

(defun rexel--stdio-failure (process)
  "Return why the connection PROCESS ended before its WebSocket opened, or nil."
  (process-get process :stdio-failure))

(defun rexel--stdio-timed-out (process)
  "Note that the connection PROCESS did not open in time.
The message, for `rexel--stdio-failure', is what PROCESS's
TIMEOUT-MESSAGE function, see `rexel--stdio-connect', says with the
last line PROCESS wrote.  Do nothing for another connection."
  (when-let* ((say (process-get process :stdio-timeout-function)))
    (let* ((stderr (process-get process :stdio-stderr))
           (text (or (and stderr (process-get stderr :text)) "")))
      (process-put process :stdio-failure
                   (funcall say (car (last (split-string text "\r?\n" t "[ \t]+"))))))))

(defun rexel--stdio-ended (process change)
  "Note why the connection PROCESS ended, after the sentinel's CHANGE.
Unless rexel deleted it, read the rest of its standard error and keep
what PROCESS's FAILURE function, see `rexel--stdio-connect', makes of
it for `rexel--stdio-failure'.  Do nothing for another connection."
  (when-let* ((stderr (process-get process :stdio-stderr))
              ((not (process-live-p process))))
    (process-put process :stdio-stderr nil)
    (unless (rexel--stdio-deleted-p change)
      ;; Its standard error can end after it does.
      (let ((end (+ (float-time) 0.5)))
        (while (and (process-live-p stderr) (< (float-time) end))
          (accept-process-output stderr 0.05)))
      (when-let* ((failure (process-get process :stdio-failure-function)))
        (process-put process :stdio-failure
                     (funcall failure (process-exit-status process)
                              (or (process-get stderr :text) "")))))
    (delete-process stderr)))

(provide 'rexel-stdio)
;;; rexel-stdio.el ends here
