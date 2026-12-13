;;; rexel-ssh-stdio.el --- Rex servers reached over ssh's standard streams for rexel -*- lexical-binding: t; -*-

;; SPDX-License-Identifier: GPL-3.0-or-later

;;; Commentary:

;; A server at an ssh+stdio:// address, ssh+stdio://[USER@]HOST[:PORT][/SOCKET],
;; is reached the way Rex's own clients reach one over ssh: each
;; connection is an ssh process running `rex __internal dial-stdio' on
;; the host, which joins ssh's standard input and output to the user's
;; server there, or to the one at SOCKET.  The WebSocket runs over that
;; pipe.  It needs no Unix socket at either end and no listener, so it
;; works from Emacs on Windows and to a Rex server on Windows, whose
;; socket is a named pipe; `rex' has to be on the PATH of a command over
;; ssh.
;;
;; The connections to a server share one ssh login, OpenSSH's connection
;; multiplexing: a master ssh runs while a connection uses the server,
;; and is a forward of rexel-ssh.el whose socket is the master's control
;; socket.  See `rexel-ssh-multiplex'.  rexel.el loads this file.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'url-util)
(require 'rexel-ssh)

(defvar rexel--connect-timeout)

(declare-function websocket-conn "websocket" (websocket))

(defcustom rexel-ssh-multiplex 'auto
  "Whether the connections to an ssh+stdio:// address share one login.
With t one ssh logs in to the host, as long as a connection uses the
server, and every connection goes through it, by OpenSSH's connection
multiplexing.  With nil each connection logs in itself.  `auto' is t
unless ssh is Windows' own OpenSSH, which cannot multiplex."
  :type '(choice (const :tag "Unless ssh is Windows' own" auto)
                 (const :tag "Always" t)
                 (const :tag "Never" nil))
  :group 'rexel)

(defconst rexel--ssh-stdio-options
  '("-T" "-e" "none" "-o" "BatchMode=yes" "-o" "LogLevel=ERROR"
    "-o" "ClearAllForwardings=yes" "-o" "ForwardAgent=no" "-o" "RemoteCommand=none")
  "Options of every ssh run for an ssh+stdio:// address.
ssh asks nothing, passes the bytes as they are, opens no forwards, runs
no command of the user's configuration and writes only its errors.")

(defconst rexel--ssh-stdio-alive
  '("-o" "ServerAliveInterval=15" "-o" "ServerAliveCountMax=3")
  "Options of an ssh with a login of its own: it notices a dead peer.
A connection through the master sends no keepalive, see
`rexel--ssh-stdio-command'.")

(defvar rexel--ssh-stdio-windows nil
  "The ssh program last checked and whether it is Windows' own, as a pair.")


;;; Addresses

(defun rexel--ssh-stdio-endpoint-p (endpoint)
  "Return non-nil if ENDPOINT is an ssh+stdio:// URL."
  (string-prefix-p "ssh+stdio://" endpoint))

(defun rexel--ssh-stdio-normalize (address)
  "Return the ssh+stdio:// URL ADDRESS as an endpoint, or nil.
It is nil unless ADDRESS is such a URL with a host and no query."
  (let ((case-fold-search t))
    (when (string-match "\\`ssh\\+stdio://\\([^/?#[:space:]]+\\)\\(/[^?#]*\\)?\\'"
                        address)
      (let ((path (match-string 2 address)))
        (concat "ssh+stdio://" (match-string 1 address)
                (and path (not (equal path "/")) path))))))

(defun rexel--ssh-stdio-split (endpoint)
  "Return (DESTINATION . SOCKET) of the ssh+stdio:// ENDPOINT.
DESTINATION is the ssh:// URL of the host, SOCKET the server to dial
there, as rex takes it with -S, or nil for the user's own.  SOCKET is
the URL's path, or a npipe: or unix: URL after its slash."
  (string-match "\\`ssh\\+stdio://\\([^/]*\\)\\(/.*\\)?\\'" endpoint)
  (cons (concat "ssh://" (match-string 1 endpoint))
        (when-let* ((path (match-string 2 endpoint)))
          (setq path (url-unhex-string path))
          (if (string-match "\\`/\\(\\(?:npipe\\|unix\\):.*\\)" path)
              (match-string 1 path)
            path))))

(defun rexel--ssh-stdio-socket-error (endpoint)
  "Return why the socket ENDPOINT names cannot be passed to rex, or nil.
The host's shell, sh or cmd.exe, reads it, so it may hold only letters,
digits and ._/:+@- and no character either shell would take apart."
  (when-let* ((socket (cdr (rexel--ssh-stdio-split endpoint)))
              ((not (string-match-p "\\`[A-Za-z0-9._/:+@-]+\\'" socket))))
    (format "the socket %s has characters rexel does not pass over ssh" socket)))


;;; Logins

(defun rexel--ssh-stdio-windows-p ()
  "Return non-nil if ssh is Windows' own OpenSSH, which cannot multiplex."
  (and (eq system-type 'windows-nt)
       (let ((ssh (executable-find "ssh")))
         (unless (equal ssh (car rexel--ssh-stdio-windows))
           (setq rexel--ssh-stdio-windows
                 (cons ssh (and ssh
                                (with-temp-buffer
                                  ;; ssh -V writes to its standard error.
                                  (ignore-errors (call-process ssh nil t nil "-V"))
                                  (goto-char (point-min))
                                  (and (search-forward "OpenSSH_for_Windows" nil t)
                                       t))))))
         (cdr rexel--ssh-stdio-windows))))

(defun rexel--ssh-stdio-multiplex-p ()
  "Return non-nil if the connections to a server share one ssh login."
  (if (eq rexel-ssh-multiplex 'auto)
      (not (rexel--ssh-stdio-windows-p))
    rexel-ssh-multiplex))

(defun rexel--ssh-stdio-control-path (socket)
  "Return the ssh option naming SOCKET as the control socket.
ssh splits the value at spaces, as in a temporary directory below a
user name with one, unless it is quoted, and expands the %s in it."
  (format "ControlPath=\"%s\"" (string-replace "%" "%%" socket)))

(defun rexel--ssh-stdio-start (ssh)
  "Start the master ssh of the forward SSH, whose socket is its control socket.
SSH is ready once ssh has logged in and made the socket, which it has
`rexel--ssh-timeout' seconds for, and fails when ssh ends.  ssh runs
until the last connection ends, when rexel stops it."
  (let* ((destination (car (rexel--ssh-stdio-split (rexel--ssh-endpoint ssh))))
         (name (rexel--ssh-name destination))
         (socket (rexel--ssh-socket ssh))
         (partial "")
         poll)
    (ignore-errors (delete-file socket))
    (setf (rexel--ssh-error ssh) nil
          (rexel--ssh-timer ssh)
          (run-at-time rexel--ssh-timeout nil
                       (lambda ()
                         (rexel--ssh-finish
                          ssh (format "ssh to %s timed out%s" name
                                      (if-let* ((line (rexel--ssh-error ssh)))
                                          (concat ": " line)
                                        ""))))))
    (condition-case e
        (setf (rexel--ssh-process ssh)
              (make-process
               :name "rexel ssh master" :buffer nil :noquery t :coding 'utf-8
               :connection-type 'pipe
               :command `("ssh" ,@rexel--ssh-stdio-options ,@rexel--ssh-stdio-alive
                          "-o" ,(format "ConnectTimeout=%d" rexel--connect-timeout)
                          "-N" "-o" "ControlMaster=yes" "-o" "ControlPersist=no"
                          "-o" ,(rexel--ssh-stdio-control-path socket)
                          "--" ,destination)
               ;; With -N all that ssh writes are its messages, on standard
               ;; output and error alike.  On Windows a running ssh -N whose
               ;; standard error is a pipe of its own keeps Emacs from running
               ;; the sentinels of other processes.
               :filter
               (lambda (_ text)
                 (let ((lines (split-string (concat partial text) "\r?\n")))
                   (setq partial (car (last lines)))
                   (dolist (line (butlast lines))
                     (setq line (string-trim line))
                     (unless (string-empty-p line)
                       (setf (rexel--ssh-error ssh) line)
                       ;; ssh cannot make the control socket.
                       (when (and (not (rexel--ssh-ready ssh))
                                  (string-search socket line))
                         (rexel--ssh-finish ssh line))))))
               :sentinel
               (lambda (process _change)
                 (unless (process-live-p process)
                   (unless (string-empty-p (string-trim partial))
                     (setf (rexel--ssh-error ssh) (string-trim partial)))
                   (rexel--ssh-finish
                    ssh (rexel--ssh-failure ssh (process-exit-status process)
                                            destination))))))
      (error (rexel--ssh-finish ssh (error-message-string e))))
    (setq poll (run-at-time 0.05 0.05
                            (lambda ()
                              (cond ((not (rexel--ssh-current-p ssh))
                                     (cancel-timer poll))
                                    ((file-exists-p socket)
                                     (cancel-timer poll)
                                     (rexel--ssh-finish ssh nil))))))))

(defun rexel--ssh-stdio-local (endpoint)
  "Return `:stdio' if a connection can dial the ssh+stdio:// ENDPOINT now.
That is once the master ssh of its login runs, at once without one, and
never for a socket that cannot be passed to rex."
  (and (not (rexel--ssh-stdio-socket-error endpoint))
       (or (not (rexel--ssh-stdio-multiplex-p))
           (rexel--ssh-local-socket endpoint))
       :stdio))

(defun rexel--ssh-stdio-open (endpoint callback)
  "Call CALLBACK once a connection can dial the ssh+stdio:// ENDPOINT.
The master ssh is started unless it runs.  CALLBACK runs from a timer,
with nil, or with a message saying why no connection can."
  (let ((failure (rexel--ssh-stdio-socket-error endpoint))
        (ssh (rexel--ssh-get endpoint)))
    (cond
     ((or failure (not (rexel--ssh-stdio-multiplex-p)))
      (run-at-time 0 nil callback failure))
     ;; The master is a forward of rexel-ssh.el, which stops it.
     ((null ssh)
      (setq ssh (rexel--make-ssh :endpoint endpoint :waiters (list callback)
                                 :socket (rexel--ssh-socket-file endpoint)))
      (push (cons endpoint ssh) rexel--ssh-forwards)
      (rexel--ssh-stdio-start ssh))
     ((rexel--ssh-ready ssh) (run-at-time 0 nil callback nil))
     (t (push callback (rexel--ssh-waiters ssh))))))


;;; Connections

(defun rexel--ssh-stdio-command (endpoint)
  "Return the command of a connection to the ssh+stdio:// ENDPOINT.
The server only takes connections from a running server: rex on the
host starts none, as one started over ssh would not be the user's on
Windows."
  (pcase-let ((`(,destination . ,socket) (rexel--ssh-stdio-split endpoint)))
    `("ssh" ,@rexel--ssh-stdio-options
      "-o" ,(format "ConnectTimeout=%d" rexel--connect-timeout)
      "-o" "ControlMaster=no"
      ,@(if (rexel--ssh-stdio-multiplex-p)
            ;; The master passes the channel on, without passing file
            ;; descriptors, which Git for Windows' ssh cannot do.  Without the
            ;; master, ssh exits with 255 at once.  The master drops a
            ;; connection that sends it a keepalive, as one would after
            ;; ServerAliveInterval of quiet, also from ssh's configuration;
            ;; the master's own keepalive notices a dead peer for them all.
            (list "-o" "ServerAliveInterval=0"
                  "-O" "proxy"
                  "-o" (rexel--ssh-stdio-control-path (rexel--ssh-socket-file endpoint)))
          `(,@rexel--ssh-stdio-alive "-o" "ControlPath=none"))
      "--" ,destination "rex" "__internal" "dial-stdio" "--autostart=false"
      ,@(and socket (list "-S" socket)))))

(defun rexel--ssh-stdio-connect (endpoint name)
  "Return a process named NAME connected to the server at ENDPOINT.
It is ssh, running `rex __internal dial-stdio' on the host, with the
property `:ssh-stdio' ENDPOINT.  What ssh writes to its standard error
is kept for `rexel--ssh-stdio-ended'."
  (let* ((stderr (make-pipe-process
                  :name (concat name " stderr") :buffer nil :noquery t :coding 'utf-8
                  :filter (lambda (process text)
                            (let ((all (concat (process-get process :text) text)))
                              (process-put process :text
                                           (substring all (max 0 (- (length all) 2000))))))
                  :sentinel #'ignore))
         (process (condition-case e
                      (make-process
                       :name name :buffer nil :noquery t :coding 'binary
                       :connection-type 'pipe :stderr stderr
                       :command (rexel--ssh-stdio-command endpoint))
                    (error (delete-process stderr)
                           (signal (car e) (cdr e))))))
    (process-put process :ssh-stdio endpoint)
    (process-put process :ssh-stderr stderr)
    process))

(defun rexel--ssh-stdio-handshake-timeout ()
  "Return the seconds a connection to an ssh+stdio:// address has to open.
Without a master its ssh logs in first, and gets as long for that as a
master does."
  (if (rexel--ssh-stdio-multiplex-p)
      rexel--connect-timeout
    (+ rexel--ssh-timeout rexel--connect-timeout)))

(defun rexel--ssh-stdio-timed-out (process)
  "Note that the connection PROCESS did not open in time, as `:ssh-failure'.
The message ends with the last line ssh wrote, if any."
  (pcase-let* ((`(,destination . ,_) (rexel--ssh-stdio-split (process-get process :ssh-stdio)))
               (stderr (process-get process :ssh-stderr))
               (line (car (last (split-string (or (and stderr (process-get stderr :text)) "")
                                              "\r?\n" t "[ \t]+")))))
    (process-put process :ssh-failure
                 (format "ssh to %s timed out%s" (rexel--ssh-name destination)
                         (if line (concat ": " line) "")))))

(defun rexel--ssh-stdio-failure (endpoint status text)
  "Return why ssh to the ssh+stdio:// ENDPOINT exited with STATUS.
TEXT is what it wrote to its standard error."
  (pcase-let* ((`(,destination . ,socket) (rexel--ssh-stdio-split endpoint))
               (name (rexel--ssh-name destination))
               (lines (split-string text "\r?\n" t "[ \t]+")))
    (cond
     ((or (eql status 127)
          (string-match-p "not recognized as an internal or external command\\|rex: \\(?:command \\)?not found"
                          text))
      (format "rex is not installed on %s" name))
     ((string-match-p "no Rex server is running" text)
      (if socket
          (format "no Rex server runs at %s on %s" socket name)
        (format "no Rex server runs on %s" name)))
     (lines (car (last lines)))
     (t (format "ssh to %s exited with status %d" name status)))))

(defun rexel--ssh-stdio-ended (process change)
  "Note why the connection PROCESS ended, after the sentinel's CHANGE.
Unless rexel deleted it, read the rest of ssh's standard error and put
the message on PROCESS as `:ssh-failure'."
  (when-let* ((stderr (process-get process :ssh-stderr))
              ((not (process-live-p process))))
    (process-put process :ssh-stderr nil)
    (unless (rexel--via-ssh-deleted-p change)
      ;; ssh's standard error can end after ssh does.
      (let ((end (+ (float-time) 0.5)))
        (while (and (process-live-p stderr) (< (float-time) end))
          (accept-process-output stderr 0.05)))
      (process-put process :ssh-failure
                   (rexel--ssh-stdio-failure (process-get process :ssh-stdio)
                                             (process-exit-status process)
                                             (or (process-get stderr :text) ""))))
    (delete-process stderr)))



;;; Either kind of ssh address

;; rexel.el reaches a server at an ssh:// address, see rexel-ssh.el, or at
;; an ssh+stdio:// one through these.

(defun rexel--via-ssh-p (endpoint)
  "Return non-nil if ENDPOINT is an ssh:// or ssh+stdio:// URL, reached over ssh."
  (or (rexel--ssh-endpoint-p endpoint) (rexel--ssh-stdio-endpoint-p endpoint)))

(defun rexel--via-ssh-local (endpoint)
  "Return what to dial for the ssh:// or ssh+stdio:// ENDPOINT, or nil.
That is the socket ssh forwards it to, once it does, or `:stdio' once a
connection can run ssh."
  (if (rexel--ssh-stdio-endpoint-p endpoint)
      (rexel--ssh-stdio-local endpoint)
    (rexel--ssh-local-socket endpoint)))

(defun rexel--via-ssh-open (endpoint callback)
  "Call CALLBACK once a connection can dial the ssh ENDPOINT.
ENDPOINT is an ssh:// or ssh+stdio:// URL.  CALLBACK is called with nil,
or with a message saying why no connection can."
  (if (rexel--ssh-stdio-endpoint-p endpoint)
      (rexel--ssh-stdio-open endpoint callback)
    (rexel--ssh-open endpoint callback)))

(defun rexel--via-ssh-stale (process)
  "Stop the ssh the connection PROCESS went through, if it still runs.
A connection to an ssh+stdio:// address that ended with its command, not
with ssh's own failure, leaves the login running."
  (unless (and (process-get process :ssh-stdio)
               (not (process-live-p process))
               (/= 255 (process-exit-status process)))
    (rexel--ssh-stale process)))

(defun rexel--via-ssh-deleted-p (change)
  "Return non-nil if the sentinel's CHANGE says rexel deleted the connection.
A network connection, as at an ssh:// address, says \"deleted\", and ssh
at an ssh+stdio:// one \"killed\", as it would for a SIGKILL from
elsewhere."
  (member change '("deleted\n" "killed\n")))

(defun rexel--via-ssh-process-p (process)
  "Return non-nil if the connection PROCESS goes through ssh."
  (or (process-get process :ssh) (process-get process :ssh-stdio)))

(defun rexel--via-ssh-failure (endpoint ws)
  "Return why ssh ended the WebSocket WS to ENDPOINT before it opened, or nil."
  (and (rexel--ssh-stdio-endpoint-p endpoint)
       (process-get (websocket-conn ws) :ssh-failure)))

(defun rexel--ssh-destination (endpoint)
  "Return the ssh:// URL of the host of the ssh ENDPOINT, or nil.
It is nil unless ENDPOINT is an ssh:// or ssh+stdio:// URL."
  (cond ((rexel--ssh-endpoint-p endpoint) (car (rexel--ssh-split endpoint)))
        ((rexel--ssh-stdio-endpoint-p endpoint) (car (rexel--ssh-stdio-split endpoint)))))

(defun rexel--via-ssh-prefix-at-once-p (endpoint)
  "Return non-nil if a new block buffer of ENDPOINT starts below its prefix.
That is its TRAMP prefix, before its shell names a directory.  Not at an
ssh+stdio:// address, whose host may run Windows: no TRAMP prefix reaches
a directory there, and its shell's directory tells which it is."
  (not (rexel--ssh-stdio-endpoint-p endpoint)))

(provide 'rexel-ssh-stdio)
;;; rexel-ssh-stdio.el ends here
