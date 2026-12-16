;;; rexel-ssh-stdio-test.el --- Tests for rexel-ssh-stdio -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of the servers at ssh+stdio:// addresses, on the helpers of
;; rexel-test.el, rexel-ssh-test.el and rexel-stdio-test.el.  ssh is replaced by shell scripts
;; that answer as ssh running `rex __internal dial-stdio' would, and a
;; test makes the master's control socket itself.

;;; Code:

(require 'cl-lib)
(require 'ert)
(require 'rexel)
(require 'rexel-test)
(require 'rexel-ssh-test)
(require 'rexel-stdio-test)

(defmacro rexel-test--with-stdio (answer &rest body)
  "Run BODY with ssh replaced as `rexel-test--with-ssh' does, by ANSWER.
The WebSocket key is `rexel-test--stdio-key', and the connections BODY
leaves are deleted after it."
  (declare (indent 1))
  `(cl-letf (((symbol-function 'websocket-genkey) (lambda () rexel-test--stdio-key)))
     (rexel-test--with-ssh ,answer
       (unwind-protect
           (progn ,@body)
         (dolist (process (process-list))
           (when (string-prefix-p "rexel ssh+stdio://" (process-name process))
             (delete-process process)))))))


;;; Addresses

(ert-deftest rexel-test-ssh-stdio-endpoints ()
  (pcase-dolist (`(,address ,endpoint)
                 '(("ssh+stdio://vm" "ssh+stdio://vm")
                   ("SSH+STDIO://me@vm:2222/run/rex.sock" "ssh+stdio://me@vm:2222/run/rex.sock")
                   ("ssh+stdio://vm/" "ssh+stdio://vm")
                   ("ssh+stdio://vm/npipe:////./pipe/rex-S-1"
                    "ssh+stdio://vm/npipe:////./pipe/rex-S-1")
                   ("ssh+stdio://" nil)
                   ("ssh+stdio://vm?x=1" nil)
                   ("ssh+http://vm" nil)))
    (should (equal endpoint (rexel--normalize-endpoint address))))
  ;; ssh:// is still the forward of a socket.
  (should (rexel--ssh-endpoint-p (rexel--normalize-endpoint "ssh://vm")))
  (should-not (rexel--ssh-endpoint-p "ssh+stdio://vm"))
  (should-not (rexel--ssh-stdio-endpoint-p "ssh://vm"))
  ;; This machine's named pipe is reached through a process too, not ssh.
  (should-not (rexel--via-ssh-p "npipe:////./pipe/rex-S-1"))
  (should-not (rexel--via-ssh-p nil))
  (should (equal '("ssh+stdio://vm") (rexel--endpoints '("ssh+stdio://vm"))))
  ;; Without Unix sockets, as on Windows, it stays while ssh:// goes.
  (cl-letf (((symbol-function 'rexel--unix-sockets-p) #'ignore))
    (should (equal '("ssh+stdio://vm") (rexel--endpoints '("ssh://vm" "ssh+stdio://vm")))))
  (pcase-dolist (`(,endpoint ,split)
                 '(("ssh+stdio://vm" ("ssh://vm"))
                   ("ssh+stdio://me@vm:2222/run/a%20b.sock" ("ssh://me@vm:2222" . "/run/a b.sock"))
                   ("ssh+stdio://vm/npipe:////./pipe/rex-S-1" ("ssh://vm" . "npipe:////./pipe/rex-S-1"))
                   ("ssh+stdio://vm/unix:///run/rex.sock" ("ssh://vm" . "unix:///run/rex.sock"))))
    (should (equal split (rexel--ssh-stdio-split endpoint)))))

(ert-deftest rexel-test-ssh-stdio-socket-characters ()
  "Only a socket both sh and cmd.exe leave alone is passed to rex."
  (should-not (rexel--ssh-stdio-socket-error "ssh+stdio://vm"))
  (should-not (rexel--ssh-stdio-socket-error "ssh+stdio://vm/run/user/1000/rex/server.sock"))
  (should-not (rexel--ssh-stdio-socket-error "ssh+stdio://vm/npipe:////./pipe/rex-S-1-5-21-500"))
  (dolist (endpoint '("ssh+stdio://mac/Users/me/Library/Application%20Support/rex/server.sock"
                      "ssh+stdio://vm/run/$HOME.sock"
                      "ssh+stdio://vm/run/a&b.sock"
                      "ssh+stdio://vm/run/%25TEMP%25.sock"))
    (should (string-match-p "has characters" (rexel--ssh-stdio-socket-error endpoint))))
  (let ((endpoint "ssh+stdio://vm/run/a%20b.sock")
        told)
    (should-not (rexel--ssh-stdio-local endpoint))
    (rexel--ssh-stdio-open endpoint (lambda (failure) (setq told (list failure))))
    (should (rexel-test--until (lambda () told)))
    (should (string-match-p "/run/a b.sock has characters" (car told)))))

(ert-deftest rexel-test-ssh-stdio-tramp ()
  "An ssh+stdio:// address serves the TRAMP prefix of its user, host and port."
  (let ((hosts '(("box" "ssh+stdio://me@box.example/run/rex.sock")
                 ("vm" "ssh+stdio://vm")))
        (rexel-tramp-hosts nil))
    ;; Also without Unix sockets, as on Windows: ssh+stdio:// needs none.
    (dolist (sockets '(t nil))
      (cl-letf (((symbol-function 'rexel--unix-sockets-p) (lambda () sockets)))
        (should (equal "box" (car (rexel--tramp-host "/ssh:me@box.example:" hosts))))
        (should-not (rexel--tramp-host "/ssh:box.example:" hosts))
        (should (equal "vm" (car (rexel--tramp-host "/scp:vm:" hosts)))))))
  (let ((conn (rexel--make-conn :host "vm" :endpoints (list "ssh+stdio://me@vm:2222")
                                :endpoint "ssh+stdio://me@vm:2222"))
        (rexel-tramp-hosts nil))
    (should (equal "/ssh:me@vm#2222:" (rexel--conn-prefix conn)))))

(ert-deftest rexel-test-ssh-stdio-windows-directory ()
  "A Windows path is told from a Unix one."
  (dolist (dir '("C:\\Users\\me" "c:/Users/me" "D:" "\\\\srv\\share\\x"))
    (should (rexel--windows-directory-p dir)))
  (dolist (dir '("/home/me" "/" "~/src" "/c/Users/me" "//srv/x"))
    (should-not (rexel--windows-directory-p dir)))
  ;; Git Bash's spelling of a drive path.
  (pcase-dolist (`(,dir ,msys)
                 '(("C:\\Users\\me" "/c/Users/me")
                   ("c:/Users/me" "/c/Users/me")
                   ("D:" "/d")
                   ("D:\\" "/d/")
                   ("D:Users" nil)
                   ("\\\\srv\\share\\x" nil)
                   ("/home/me" nil)))
    (should (equal msys (rexel--msys-directory dir)))))

(ert-deftest rexel-test-ssh-stdio-remote-directory ()
  "A shell's directory is one of Emacs here, below a prefix, or none."
  (let ((rexel-tramp-hosts nil))
    (should (equal "C:\\Users\\me"
                   (rexel--remote-directory (rexel--make-conn) "C:\\Users\\me")))
    (let ((conn (rexel--make-conn :host "vm" :endpoints (list "ssh+stdio://vm")
                                  :endpoint "ssh+stdio://vm")))
      (should (equal "/ssh:vm:/home/me" (rexel--remote-directory conn "/home/me")))
      ;; The derived prefix may reach cmd.exe.
      (should-not (rexel--remote-directory conn "C:\\Users\\me"))
      (let ((rexel-tramp-hosts '(("vm" . "/ssh:vm-bash:"))))
        (should (equal "/ssh:vm-bash:/c/Users/me"
                       (rexel--remote-directory conn "C:\\Users\\me")))
        (should (equal "/ssh:vm-bash:/home/me" (rexel--remote-directory conn "/home/me")))
        (should-not (rexel--remote-directory conn "\\\\srv\\share"))))
    (let ((conn (rexel--make-conn :host "far" :endpoints (list "https://far:7297")
                                  :endpoint "https://far:7297")))
      (should-not (rexel--remote-directory conn "/home/me")))))

(ert-deftest rexel-test-ssh-stdio-block-waits-for-its-shell ()
  "A block at an ssh+stdio:// address starts here and follows its shell where TRAMP can."
  (let ((conn (rexel--make-conn :host "vm" :endpoints (list "ssh+stdio://vm")
                                :endpoint "ssh+stdio://vm"))
        (rexel-tramp-hosts nil)
        dirs)
    (cl-letf (((symbol-function 'ghostel-make-terminal)
               (lambda (buffer &rest _) buffer))
              ((symbol-function 'rexel-block-mode) #'ignore)
              ((symbol-function 'rexel--open-data-connection) #'ignore)
              ((symbol-function 'rexel--ports-fetch) #'ignore)
              ((symbol-function 'ghostel-set-directory)
               (lambda (dir) (push dir dirs))))
      (with-temp-buffer
        (setq default-directory "/usr/lib/")
        (rexel--attach-block-buffer conn "s" "block:00000a" (current-buffer))
        (should (equal "/usr/lib/" default-directory))
        (rexel--on-process-changed
         conn '((foreground . ((name . "pwsh") (pid . 2) (cwd . "C:\\Users\\me")))))
        (should-not dirs)
        (rexel--on-process-changed
         conn '((foreground . ((name . "zsh") (pid . 2) (cwd . "/home/me")))))
        (should (equal '("/ssh:vm:/home/me") dirs))
        ;; An entry of `rexel-tramp-hosts' reaches Git Bash.
        (setq dirs nil)
        (let ((rexel-tramp-hosts '(("vm" . "/ssh:vm-bash:"))))
          (rexel--on-process-changed
           conn '((foreground . ((name . "pwsh") (pid . 2) (cwd . "C:\\Users\\me")))))
          (should (equal '("/ssh:vm-bash:/c/Users/me") dirs))
          (rexel--on-process-changed
           conn '((foreground . ((name . "pwsh") (pid . 2) (cwd . "\\\\srv\\share")))))
          (should (equal '("/ssh:vm-bash:/c/Users/me") dirs)))))
    ;; An ssh:// address is always a Unix host's.
    (setf (rexel--conn-endpoint conn) "ssh://vm"
          (rexel--conn-endpoints conn) (list "ssh://vm"))
    (cl-letf (((symbol-function 'ghostel-make-terminal)
               (lambda (buffer &rest _) buffer))
              ((symbol-function 'rexel-block-mode) #'ignore)
              ((symbol-function 'rexel--open-data-connection) #'ignore)
              ((symbol-function 'rexel--ports-fetch) #'ignore))
      (with-temp-buffer
        (setq default-directory "/usr/lib/")
        (rexel--attach-block-buffer conn "s" "block:00000b" (current-buffer))
        (should (equal "/ssh:vm:/" default-directory))))))


;;; Commands

(ert-deftest rexel-test-ssh-stdio-command ()
  "A connection runs rex's dial-stdio over ssh, through the master or not."
  (let ((rexel--ssh-directory nil)
        (rexel--connect-timeout 7))
    (unwind-protect
        (let* ((rexel-ssh-multiplex nil)
               (command (rexel--ssh-stdio-command "ssh+stdio://me@vm:2222")))
          (should (equal "ssh" (car command)))
          (should (equal '("ssh://me@vm:2222" "rex" "__internal" "dial-stdio" "--autostart=false")
                         (cdr (member "--" command))))
          (dolist (option '("BatchMode=yes" "LogLevel=ERROR" "ClearAllForwardings=yes"
                            "RemoteCommand=none" "ConnectTimeout=7"
                            "ControlMaster=no" "ControlPath=none"
                            "ServerAliveInterval=15"))
            (should (member option command)))
          (should (equal "none" (cadr (member "-e" command))))
          (should (member "-T" command))
          (should-not (member "-O" command))
          (let ((rexel-ssh-multiplex t))
            (setq command (rexel--ssh-stdio-command "ssh+stdio://vm/npipe:////./pipe/rex"))
            (should (equal '("ssh://vm" "rex" "__internal" "dial-stdio" "--autostart=false"
                             "-S" "npipe:////./pipe/rex")
                           (cdr (member "--" command))))
            (should (equal "proxy" (cadr (member "-O" command))))
            ;; The master drops a connection that sends a keepalive.
            (should (member "ServerAliveInterval=0" command))
            (should-not (member "ServerAliveInterval=15" command))
            (should (member (format "ControlPath=\"%s\""
                                    (rexel--ssh-socket-file "ssh+stdio://vm/npipe:////./pipe/rex"))
                            command))
            (should-not (member "ControlPath=none" command))))
      (when rexel--ssh-directory
        (delete-directory rexel--ssh-directory t)))))

(ert-deftest rexel-test-ssh-stdio-control-path ()
  "The control socket is quoted for ssh, which would split it at a space."
  (should (equal "ControlPath=\"C:/Users/A B/Temp/rexel-ssh-1/x.sock\""
                 (rexel--ssh-stdio-control-path "C:/Users/A B/Temp/rexel-ssh-1/x.sock")))
  (should (equal "ControlPath=\"/tmp/50%%/x.sock\""
                 (rexel--ssh-stdio-control-path "/tmp/50%/x.sock"))))

(ert-deftest rexel-test-ssh-stdio-handshake-timeout ()
  "A connection with a login of its own has the master's time for it too."
  (let ((rexel--connect-timeout 10)
        (rexel--ssh-timeout 30))
    (let ((rexel-ssh-multiplex t))
      (should (= 10 (rexel--ssh-stdio-handshake-timeout))))
    (let ((rexel-ssh-multiplex nil))
      (should (= 40 (rexel--ssh-stdio-handshake-timeout))))))

(ert-deftest rexel-test-ssh-stdio-multiplex ()
  "`auto' multiplexes unless ssh is Windows' own."
  (let ((rexel-ssh-multiplex 'auto))
    (cl-letf (((symbol-function 'rexel--ssh-stdio-windows-p) (lambda () nil)))
      (should (rexel--ssh-stdio-multiplex-p)))
    (cl-letf (((symbol-function 'rexel--ssh-stdio-windows-p) (lambda () t)))
      (should-not (rexel--ssh-stdio-multiplex-p))
      (let ((rexel-ssh-multiplex t))
        (should (rexel--ssh-stdio-multiplex-p)))))
  (let ((rexel-ssh-multiplex nil))
    (should-not (rexel--ssh-stdio-multiplex-p)))
  (let ((system-type 'gnu/linux))
    (should-not (rexel--ssh-stdio-windows-p))))

(ert-deftest rexel-test-ssh-stdio-windows-ssh ()
  "Windows' own ssh is told by its version, once for each program."
  (let ((system-type 'windows-nt)
        (rexel--ssh-stdio-windows nil)
        (ssh "c:/Program Files/Git/usr/bin/ssh.exe")
        (version "OpenSSH_10.6p2, OpenSSL 4.1.0 23 Oct 2026\n")
        (runs 0))
    (cl-letf (((symbol-function 'executable-find) (lambda (_) ssh))
              ((symbol-function 'call-process)
               (lambda (&rest _) (cl-incf runs) (insert version) 0)))
      (should-not (rexel--ssh-stdio-windows-p))
      (should-not (rexel--ssh-stdio-windows-p))
      (should (= 1 runs))
      (setq ssh "C:/WINDOWS/System32/OpenSSH/ssh.exe"
            version "OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2\n")
      (should (rexel--ssh-stdio-windows-p))
      (should (= 2 runs))
      (setq ssh nil)
      (should-not (rexel--ssh-stdio-windows-p)))))

(ert-deftest rexel-test-ssh-stdio-failures ()
  "What ssh and rex write when a connection fails says why."
  (pcase-dolist (`(,endpoint ,status ,text ,failure)
                 '(("ssh+stdio://vm" 127 "bash: line 1: rex: command not found\n"
                    "rex is not installed on vm")
                   ("ssh+stdio://vm" 1 "'rex' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n"
                    "rex is not installed on vm")
                   ("ssh+stdio://vm" 1 "Error: no Rex server is running at \\\\.\\pipe\\rex-S-1, and autostart is disabled\n"
                    "no Rex server runs on vm")
                   ("ssh+stdio://vm/run/rex.sock" 1 "Error: no Rex server is running at /run/rex.sock, and autostart is disabled\n"
                    "no Rex server runs at /run/rex.sock on vm")
                   ("ssh+stdio://me@vm" 255 "me@vm: Permission denied (publickey).\r\n"
                    "me@vm: Permission denied (publickey).")
                   ("ssh+stdio://vm" 255 "" "ssh to vm exited with status 255")))
    (should (equal failure (rexel--ssh-stdio-failure endpoint status text)))))


;;; Connections

(ert-deftest rexel-test-ssh-stdio-ws-open ()
  "A WebSocket runs over ssh's standard streams, without a master."
  (let ((rexel-ssh-multiplex nil))
    (rexel-test--with-stdio (lambda (_args) rexel-test--dial-stdio-script)
      (let ((endpoint "ssh+stdio://vm")
            opened messages)
        (should (eq :stdio (rexel--via-ssh-local endpoint)))
        (let* ((ws (rexel--ws-open endpoint "/api/control" "rex.control.v1"
                                   (lambda (_ws) (setq opened t))
                                   (lambda (_ws frame)
                                     (push (websocket-frame-text frame) messages))
                                   #'ignore))
               (process (websocket-conn ws)))
          (should (equal '("ssh://vm" "rex" "__internal" "dial-stdio" "--autostart=false")
                         (cdr (member "--" (car rexel-test--ssh-runs)))))
          (should (rexel--stdio-process-p process))
          (should (rexel-test--until (lambda () messages)))
          (should opened)
          (should (equal '("hello") messages))
          (should (websocket-openp ws))
          ;; No master to forget: the process alone ends.
          (should-not rexel--ssh-forwards)
          (let ((stderr (process-get process :stdio-stderr)))
            (delete-process process)
            (should (rexel-test--until (lambda () (not (process-live-p stderr)))))))))))

(ert-deftest rexel-test-ssh-stdio-dial-failure ()
  "A connection that ssh ends before the WebSocket opens tells why."
  (let ((rexel-ssh-multiplex nil)
        (rexel--conns nil)
        shown)
    (rexel-test--with-stdio
        (lambda (_args)
          (concat "echo 'Error: no Rex server is running at x, and autostart is disabled' >&2; "
                  "exit 1"))
      (cl-letf (((symbol-function 'message)
                 (lambda (format &rest args)
                   (when format (push (apply #'format-message format args) shown)))))
        (rexel--connect '("vm" "ssh+stdio://vm") #'ignore)
        (should (rexel-test--until
                 (lambda () (member "rexel: cannot reach vm: no Rex server runs on vm" shown))))
        (should-not rexel--conns)))))

(ert-deftest rexel-test-ssh-stdio-dial-timeout ()
  "A connection that does not open in time says so, not that ssh was killed."
  (let ((rexel-ssh-multiplex nil)
        (rexel--connect-timeout 1)
        (rexel--ssh-timeout 0)
        (rexel--conns nil)
        shown)
    (rexel-test--with-stdio
        (lambda (_args) "echo 'Warning: slow login' >&2; sleep 30")
      (cl-letf (((symbol-function 'message)
                 (lambda (format &rest args)
                   (when format (push (apply #'format-message format args) shown)))))
        (rexel--connect '("vm" "ssh+stdio://vm") #'ignore)
        (should (rexel-test--until
                 (lambda () (cl-some (lambda (m) (string-prefix-p "rexel: cannot reach" m))
                                     shown))))
        (should (member "rexel: cannot reach vm: ssh to vm timed out: Warning: slow login"
                        shown))))))

(ert-deftest rexel-test-ssh-stdio-master ()
  "Connections wait for the master ssh of their login and go through it."
  (let ((rexel-ssh-multiplex t))
    (rexel-test--with-stdio (lambda (args)
                              (if (member "ControlMaster=yes" args)
                                  "sleep 30"
                                rexel-test--dial-stdio-script))
      (let* ((endpoint "ssh+stdio://me@vm")
             (control (rexel--ssh-socket-file endpoint))
             told)
        (should-not (rexel--via-ssh-local endpoint))
        (rexel--via-ssh-open endpoint (lambda (failure) (push (list failure) told)))
        (let ((args (car rexel-test--ssh-runs)))
          (should (member "-N" args))
          (should (member "ControlMaster=yes" args))
          (should (member "ControlPersist=no" args))
          (should (member (format "ControlPath=\"%s\"" control) args))
          (should (member "LogLevel=ERROR" args))
          (should-not (member "ControlPath=none" args))
          (should (equal '("ssh://me@vm") (cdr (member "--" args)))))
        ;; A second dial waits for the same master.
        (rexel--via-ssh-open endpoint (lambda (failure) (push (list failure) told)))
        (should (= 1 (length rexel-test--ssh-runs)))
        ;; The master is ready once it has made its control socket.
        (with-temp-file control)
        (should (rexel-test--until (lambda () (= 2 (length told)))))
        (should (equal '((nil) (nil)) told))
        (should (eq :stdio (rexel--via-ssh-local endpoint)))
        (let* ((master (cdr (assoc endpoint rexel--ssh-forwards)))
               (ws (rexel--ws-open endpoint "/api/data" "rex.control.v1"
                                   #'ignore #'ignore #'ignore))
               (process (websocket-conn ws)))
          (should (member (format "ControlPath=\"%s\"" control) (car rexel-test--ssh-runs)))
          (should (eq master (process-get process :ssh)))
          (should (rexel-test--until (lambda () (websocket-openp ws))))
          ;; A connection whose command ended leaves the login running.
          (cl-letf (((symbol-function 'process-exit-status) (lambda (_) 1)))
            (delete-process process)
            (rexel--via-ssh-stale process))
          (should (assoc endpoint rexel--ssh-forwards))
          ;; One that ssh ended stops it.
          (cl-letf (((symbol-function 'process-exit-status) (lambda (_) 255)))
            (rexel--via-ssh-stale process))
          (should-not rexel--ssh-forwards)
          (should-not (process-live-p (rexel--ssh-process master)))
          (should-not (file-exists-p control)))))))

(ert-deftest rexel-test-ssh-stdio-master-fails ()
  "A master ssh that ends fails the dials waiting for it, with its last line."
  (let ((rexel-ssh-multiplex t))
    (rexel-test--with-stdio
        (lambda (_args) "echo 'ssh: Could not resolve hostname vm' >&2; exit 255")
      (let ((endpoint "ssh+stdio://vm")
            told)
        (rexel--via-ssh-open endpoint (lambda (failure) (setq told (list failure))))
        (should (rexel-test--until (lambda () told)))
        (should (equal '("ssh: Could not resolve hostname vm") told))
        (should-not rexel--ssh-forwards)))))

(ert-deftest rexel-test-ssh-stdio-leave-servers ()
  "An exiting Emacs waits for the ssh of a connection to pass its close frame."
  (let* ((rexel--exit-timeout 0.2)
         (process (make-pipe-process :name "rexel-test-stdio" :noquery t))
         (ws (websocket-inner-create :conn process :url "ws://rex/api/control"
                                     :accept-string "x"))
         (conn (rexel--make-conn :ws ws :endpoints (list "ssh+stdio://vm")))
         (rexel--conns (list conn))
         waited)
    (unwind-protect
        (progn
          (setf (websocket-ready-state ws) 'open)
          (process-put process :stdio t)
          (cl-letf (((symbol-function 'process-send-string) #'ignore)
                    ((symbol-function 'accept-process-output)
                     (lambda (&rest _) (setq waited t) (sleep-for 0.05))))
            (rexel--leave-servers))
          (should waited))
      (delete-process process))))

(provide 'rexel-ssh-stdio-test)
;;; rexel-ssh-stdio-test.el ends here
