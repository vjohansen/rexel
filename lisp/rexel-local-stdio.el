;;; rexel-local-stdio.el --- This machine's Rex server on a named pipe -*- lexical-binding: t; -*-

;; SPDX-License-Identifier: GPL-3.0-or-later

;;; Commentary:

;; This machine's Rex server, reached when Emacs cannot open its socket.
;;
;; rexel talks to a Rex server over WebSockets: one control connection
;; and one data connection per block.  For this machine's server the
;; stream under them is usually the server's Unix socket.  On Windows it
;; cannot be: Rex there listens on a named pipe, which `rex server status
;; --json' reports as
;;
;;   "endpoint": "npipe:////./pipe/rex-S-1-5-21-..."
;;
;; and Emacs on Windows can open neither a Unix socket nor a named pipe.
;; Without this file the only way in was an extra TCP listener on
;; loopback, which the server admits anonymously: every process on the
;; machine, of any user, could connect.  The named pipe admits only the
;; user's own processes.
;;
;; At an npipe: endpoint each connection is the process
;;
;;   rex __internal dial-stdio --autostart=false -S npipe:////./pipe/rex-...
;;
;; which joins its standard input and output to the server's pipe, as
;; Rex's own clients connect; rexel-stdio.el runs it.  This file gives
;; the command and the messages.
;;
;; `rexel--hosts' takes the endpoint from `rex server status --json' and
;; lists it as this machine's server, with label nil; that status
;; answered at all means the server runs, as Emacs cannot probe a pipe.
;; `rexel-hosts' takes no npipe: address.  rex is `rexel--program', which
;; on Windows also looks where the installer puts rex.exe.
;;
;; Each connection is a rex process: one for the control connection and
;; one per open block buffer.  rexel.el loads this file.

;;; Code:

(require 'subr-x)
(require 'rexel-stdio)

(defvar rexel-program)

(declare-function rexel--program "rexel" ())

(defun rexel--local-stdio-endpoint-p (endpoint)
  "Return non-nil if ENDPOINT is an npipe: URL, a named pipe on this machine.
ENDPOINT may be nil, as a connection's is before it has one."
  (let ((case-fold-search t))
    (and (stringp endpoint) (string-match-p "\\`npipe:" endpoint))))

(defun rexel--local-stdio-normalize (address)
  "Return the npipe: URL ADDRESS as an endpoint, or nil.
It is nil unless ADDRESS is such a URL naming a pipe, as
npipe:////./pipe/NAME.  The scheme is put in lower case; the rest stays
as rex wrote it."
  (let ((case-fold-search t))
    (when (string-match "\\`npipe:\\(//[^?#[:space:]]*pipe/[^/?#[:space:]]+\\)\\'"
                        address)
      (concat "npipe:" (match-string 1 address)))))

(defun rexel--local-stdio-command (endpoint)
  "Return the command of a connection to the server at the npipe: ENDPOINT.
It runs rex, which only joins a running server: it starts none.
Signal an error if rex cannot be found."
  (list (or (rexel--program)
            (error "Cannot find %s; see `rexel-program'" rexel-program))
        "__internal" "dial-stdio" "--autostart=false" "-S" endpoint))

(defun rexel--local-stdio-failure (status text)
  "Return why rex dialling a named pipe exited with STATUS.
TEXT is what it wrote to its standard error.  The message that the
server cannot be reached names the pipe already."
  (let ((lines (split-string text "\r?\n" t "[ \t]+")))
    (cond
     ((string-match-p "no Rex server is running" text)
      "no Rex server is running")
     (lines (string-remove-prefix "Error: " (car (last lines))))
     (t (format "rex exited with status %d" status)))))

(defun rexel--local-stdio-timeout-message (line)
  "Return the message that a connection to a named pipe did not open in time.
LINE is the last line rex wrote, or nil."
  (format "the server did not answer%s" (if line (concat ": " line) "")))

(defun rexel--local-stdio-connect (endpoint name)
  "Return a process named NAME connected to the server at the npipe: ENDPOINT.
It is rex, see `rexel--local-stdio-command'."
  (rexel--stdio-connect name (rexel--local-stdio-command endpoint)
                        :failure #'rexel--local-stdio-failure
                        :timeout-message #'rexel--local-stdio-timeout-message))

(provide 'rexel-local-stdio)
;;; rexel-local-stdio.el ends here
