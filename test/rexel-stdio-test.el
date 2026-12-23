;;; rexel-stdio-test.el --- Tests for rexel-stdio -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of connections that are a process's standard streams, run on
;; shell scripts, and the helpers of the tests of each kind of them.

;;; Code:

(require 'cl-lib)
(require 'ert)
(require 'rexel)
(require 'rexel-test)
(require 'rexel-ssh-test)

(defconst rexel-test--stdio-key "dGhlIHNhbXBsZSBub25jZQ=="
  "The WebSocket key of the connections, whose accept string is known.")

(defconst rexel-test--dial-stdio-script
  (concat
   ;; The request ends with an empty line.
   "while IFS= read -r line; do case \"$line\" in \"$(printf '\\r')\"|'') break;; esac; done; "
   "printf 'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\n"
   "Connection: Upgrade\\r\\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\\r\\n"
   "Sec-WebSocket-Protocol: rex.control.v1\\r\\n\\r\\n'; "
   ;; A text frame from the server: hello.
   "printf '\\201\\005hello'; sleep 30")
  "A script answering a WebSocket upgrade as rex's dial-stdio does.")

(defun rexel-test--stdio-run (script &rest keys)
  "Return a connection running the shell SCRIPT, made with KEYS.
Its sentinel notes why it ended, as `rexel--ws-open' does."
  (let ((process (apply #'rexel--stdio-connect "rexel-test-stdio" (list "sh" "-c" script)
                        keys)))
    (set-process-sentinel process #'rexel--stdio-ended)
    process))

(ert-deftest rexel-test-stdio-deleted ()
  "rexel deleting a connection is told from its ending, a process or not."
  (should (rexel--stdio-deleted-p "deleted\n"))
  (should (rexel--stdio-deleted-p "killed\n"))
  (should-not (rexel--stdio-deleted-p "finished\n"))
  (should-not (rexel--stdio-deleted-p "exited abnormally with code 255\n")))

(ert-deftest rexel-test-stdio-ended ()
  "A process that ends says why, from its exit status and standard error."
  (let ((process (rexel-test--stdio-run
                  "echo 'first' >&2; echo 'last' >&2; exit 3"
                  :failure (lambda (status text)
                             (format "%d %s" status (string-trim text))))))
    (should (rexel--stdio-process-p process))
    (should (rexel-test--until (lambda () (rexel--stdio-failure process))))
    (should (equal "3 first\nlast" (rexel--stdio-failure process)))
    ;; Its standard error is closed with it.
    (should-not (process-get process :stdio-stderr))))

(ert-deftest rexel-test-stdio-deleted-says-nothing ()
  "A process rexel deletes has no failure to tell."
  (let* ((called nil)
         (process (rexel-test--stdio-run
                   "sleep 30" :failure (lambda (&rest _) (setq called t) "failed")))
         (stderr (process-get process :stdio-stderr)))
    (delete-process process)
    (should (rexel-test--until (lambda () (not (process-live-p stderr)))))
    (should-not called)
    (should-not (rexel--stdio-failure process))))

(ert-deftest rexel-test-stdio-timed-out ()
  "A process that does not open in time says so with its last line."
  (let ((process (rexel-test--stdio-run
                  "echo 'one' >&2; echo 'two  ' >&2; sleep 30"
                  :timeout-message (lambda (line) (format "slow: %s" line))
                  :timeout 7)))
    (unwind-protect
        (progn
          (should (= 7 (process-get process :stdio-timeout)))
          (should (rexel-test--until
                   (lambda ()
                     (let ((stderr (process-get process :stdio-stderr)))
                       (string-search "two" (or (process-get stderr :text) ""))))))
          (rexel--stdio-timed-out process)
          (should (equal "slow: two" (rexel--stdio-failure process))))
      (delete-process process))))

(ert-deftest rexel-test-stdio-other-connections ()
  "A connection that is no process is left alone."
  (let ((process (make-pipe-process :name "rexel-test-stdio-other" :noquery t)))
    (unwind-protect
        (progn
          (should-not (rexel--stdio-process-p process))
          (rexel--stdio-timed-out process)
          (rexel--stdio-ended process "finished\n")
          (should-not (rexel--stdio-failure process)))
      (delete-process process))))

(ert-deftest rexel-test-stdio-no-command ()
  "A command that cannot run leaves no standard error behind."
  (let ((before (length (process-list))))
    (should-error (rexel--stdio-connect "rexel-test-stdio" '("rexel-test-no-such-program")))
    (should (= before (length (process-list))))))

(ert-deftest rexel-test-stdio-w32-pipe-buffer-size ()
  "A stdio connection widens a small Windows pipe buffer, keeping a larger one."
  (let (seen-main seen-stderr)
    (cl-letf (((symbol-function #'make-pipe-process)
               (lambda (&rest _)
                 (setq seen-stderr (and (boundp 'w32-pipe-buffer-size)
                                        (symbol-value 'w32-pipe-buffer-size)))
                 'stderr))
              ((symbol-function #'make-process)
               (lambda (&rest _)
                 (setq seen-main (symbol-value 'w32-pipe-buffer-size))
                 'proc))
              ((symbol-function #'process-put) #'ignore))
      (dlet ((w32-pipe-buffer-size 0))
        (rexel--stdio-connect "rexel-test-stdio" '("true"))
        (should (= rexel--stdio-pipe-buffer-size seen-main))
        (should (= 0 seen-stderr)))
      (dlet ((w32-pipe-buffer-size (* 1024 1024)))
        (rexel--stdio-connect "rexel-test-stdio" '("true"))
        (should (= (* 1024 1024) seen-main))
        (should (= (* 1024 1024) seen-stderr))))))

(provide 'rexel-stdio-test)
;;; rexel-stdio-test.el ends here
