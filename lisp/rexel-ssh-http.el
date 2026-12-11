;;; rexel-ssh-http.el --- Rex servers reached through ssh tunnels for rexel -*- lexical-binding: t; -*-

;; SPDX-License-Identifier: GPL-3.0-or-later

;;; Commentary:

;; A server at an ssh+http:// address, ssh+http://[USER@]HOST[:PORT][/LISTENER],
;; is reached through an ssh tunnel to its http listener on port LISTENER
;; of the host's 127.0.0.1, by default Rex's port 7297: ssh listens on a
;; port of 127.0.0.1 here, and every connection to the server dials that.
;;
;; Unlike an ssh:// address, which forwards the server's Unix socket, this
;; needs a Unix socket at neither end, so it works from Emacs on Windows
;; and to a Rex server on Windows, which listens on a named pipe.  The
;; listener has to let anyone in, as `rex server install -- --extra-listen
;; http://127.0.0.1:7297 --allow-anonymous' makes it.  rexel.el loads this
;; file.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'rexel-ssh)

(defvar rexel--connect-timeout)

(declare-function rexel--write-earliest "rexel" (process))

(cl-defstruct (rexel--ssh-http (:constructor rexel--make-ssh-http))
  "The ssh tunnel to the server at the ssh+http:// ENDPOINT.
PORT is the port of 127.0.0.1 that ssh listens on.  PROCESS is ssh.
READY is non-nil once PORT takes connections.  WAITERS are the functions
to call then with nil, or with a message saying why it will not.  ERROR
is the last line ssh wrote.  TIMER is the timer of ssh's deadline, and
POLL the one trying PORT until it takes connections."
  endpoint port process ready waiters error timer poll)

(defvar rexel--ssh-http-tunnels nil
  "Alist from an ssh+http:// endpoint to its `rexel--ssh-http'.")


;;; Addresses

(defun rexel--ssh-http-endpoint-p (endpoint)
  "Return non-nil if ENDPOINT is an ssh+http:// URL."
  (string-prefix-p "ssh+http://" endpoint))

(defun rexel--ssh-http-split (endpoint)
  "Return (DESTINATION . LISTENER) of the ssh+http:// ENDPOINT.
DESTINATION is the ssh:// URL of the host, LISTENER the port of the
server's listener there.  ENDPOINT names it, as `rexel--normalize-endpoint'
makes sure."
  (string-match "\\`ssh\\+http://\\([^/]*\\)/\\([0-9]+\\)\\'" endpoint)
  (cons (concat "ssh://" (match-string 1 endpoint))
        (string-to-number (match-string 2 endpoint))))


;;; Tunnels

(defun rexel--ssh-http-get (endpoint)
  "Return the tunnel of ENDPOINT, or nil."
  (alist-get endpoint rexel--ssh-http-tunnels nil nil #'equal))

(defun rexel--ssh-http-current-p (tunnel)
  "Return non-nil if TUNNEL is the tunnel of its endpoint."
  (eq tunnel (rexel--ssh-http-get (rexel--ssh-http-endpoint tunnel))))

(defun rexel--ssh-http-free-port ()
  "Return a port of 127.0.0.1 that nothing listens on now."
  (let ((server (make-network-process :name "rexel ssh port" :server t
                                      :host "127.0.0.1" :service t :noquery t)))
    (prog1 (process-contact server :service)
      (delete-process server))))

(defun rexel--ssh-http-local (endpoint)
  "Return the http URL ssh tunnels ENDPOINT to once it takes connections, or nil.
A tunnel whose ssh ended is forgotten."
  (when-let* ((tunnel (rexel--ssh-http-get endpoint))
              ((rexel--ssh-http-ready tunnel)))
    (if (process-live-p (rexel--ssh-http-process tunnel))
        (format "http://127.0.0.1:%d" (rexel--ssh-http-port tunnel))
      (rexel--ssh-http-finish tunnel "the ssh tunnel ended")
      nil)))

(defun rexel--ssh-http-open (endpoint callback)
  "Call CALLBACK once ssh tunnels to the server at ENDPOINT.
ssh is started unless it runs.  CALLBACK runs from a timer, with nil, or
with a message saying why ssh does not tunnel to it."
  (let ((tunnel (rexel--ssh-http-get endpoint)))
    (cond
     ((null tunnel)
      (setq tunnel (rexel--make-ssh-http :endpoint endpoint :waiters (list callback)))
      (push (cons endpoint tunnel) rexel--ssh-http-tunnels)
      (rexel--ssh-http-start tunnel))
     ((rexel--ssh-http-ready tunnel) (run-at-time 0 nil callback nil))
     (t (push callback (rexel--ssh-http-waiters tunnel))))))

(defun rexel--ssh-http-start (tunnel)
  "Start the ssh of TUNNEL, which is ready once its port takes connections.
ssh has `rexel--ssh-timeout' seconds for that.  Ready means only that ssh
listens here: whether the server's listener answers on the host shows
when a connection through the tunnel opens its WebSocket."
  (pcase-let* ((`(,destination . ,listener)
                (rexel--ssh-http-split (rexel--ssh-http-endpoint tunnel)))
               (name (string-remove-prefix "ssh://" destination))
               (port (rexel--ssh-http-free-port))
               (partial "")
               (probe nil))
    (setf (rexel--ssh-http-port tunnel) port
          (rexel--ssh-http-timer tunnel)
          (run-at-time rexel--ssh-timeout nil
                       (lambda ()
                         (rexel--ssh-http-finish
                          tunnel (format "ssh to %s timed out%s" name
                                         (if-let* ((line (rexel--ssh-http-error tunnel)))
                                             (concat ": " line)
                                           "")))))
          (rexel--ssh-http-poll tunnel)
          (run-at-time
           0.05 0.05
           (lambda ()
             ;; A refused connection takes Windows a while to tell.
             (unless (process-live-p probe)
               (setq probe
                     (ignore-errors
                       (make-network-process
                        :name "rexel ssh probe" :buffer nil :noquery t
                        :host "127.0.0.1" :service port :nowait t
                        :sentinel (lambda (process _change)
                                    (when (eq (process-status process) 'open)
                                      (rexel--ssh-http-finish tunnel nil))
                                    (delete-process process)))))))))
    (condition-case e
        (setf (rexel--ssh-http-process tunnel)
              (make-process
               :name "rexel ssh tunnel" :buffer nil :noquery t :coding 'utf-8
               :connection-type 'pipe
               :command `("ssh" ,@rexel--ssh-options
                          "-o" ,(format "ConnectTimeout=%d" rexel--connect-timeout)
                          ;; The forwards of the user's ssh configuration may fail.
                          "-N" "-o" "ExitOnForwardFailure=no"
                          "-L" ,(format "127.0.0.1:%d:127.0.0.1:%d" port listener)
                          "--" ,destination)
               ;; With -N, all ssh writes are its messages.
               :filter
               (lambda (_ text)
                 (let ((lines (split-string (concat partial text) "\r?\n")))
                   (setq partial (car (last lines)))
                   (dolist (line (butlast lines))
                     (setq line (string-trim line))
                     (unless (string-empty-p line)
                       (setf (rexel--ssh-http-error tunnel) line)
                       ;; ssh cannot listen on the port.
                       (when (and (not (rexel--ssh-http-ready tunnel))
                                  (string-match-p (format "\\b%d\\b" port) line))
                         (rexel--ssh-http-finish tunnel line))))))
               :sentinel
               (lambda (process _change)
                 (unless (process-live-p process)
                   (unless (string-empty-p (string-trim partial))
                     (setf (rexel--ssh-http-error tunnel) (string-trim partial)))
                   (rexel--ssh-http-finish
                    tunnel (or (rexel--ssh-http-error tunnel)
                               (format "ssh to %s exited with status %d"
                                       name (process-exit-status process))))))))
      (error (rexel--ssh-http-finish tunnel (error-message-string e))))))

(defun rexel--ssh-http-finish (tunnel failure)
  "Tell the waiters of TUNNEL that it is ready, or FAILURE.
With FAILURE, a message, the tunnel is forgotten and its ssh stopped.
Do nothing unless TUNNEL is still its endpoint's tunnel."
  (when (rexel--ssh-http-current-p tunnel)
    (dolist (timer (list (rexel--ssh-http-timer tunnel) (rexel--ssh-http-poll tunnel)))
      (when timer
        (cancel-timer timer)))
    (if (not failure)
        (setf (rexel--ssh-http-ready tunnel) t)
      (setq rexel--ssh-http-tunnels
            (cl-remove tunnel rexel--ssh-http-tunnels :key #'cdr))
      (when-let* ((process (rexel--ssh-http-process tunnel)))
        (delete-process process)))
    (dolist (waiter (nreverse (cl-shiftf (rexel--ssh-http-waiters tunnel) nil)))
      (run-at-time 0 nil waiter failure))))

(defun rexel--ssh-http-close (endpoint)
  "Stop the ssh tunnel to the server at ENDPOINT, if it runs."
  (when-let* ((tunnel (rexel--ssh-http-get endpoint)))
    (rexel--ssh-http-finish tunnel "the ssh tunnel was stopped")))

(defun rexel--ssh-http-mark (process endpoint)
  "Note on the connection PROCESS that it goes through ENDPOINT's tunnel."
  (process-put process :ssh-http (rexel--ssh-http-get endpoint)))

(defun rexel--ssh-http-stale (process)
  "Stop the ssh tunnel the connection PROCESS went through, if it still runs.
It is left running while a connection through it is written to."
  (let ((tunnel (process-get process :ssh-http)))
    (when (and tunnel (rexel--ssh-http-current-p tunnel)
               ;; The connections through an ssh share one link: the silence
               ;; can be that write's bytes going first.
               (not (cl-some (lambda (other)
                               (and (eq tunnel (process-get other :ssh-http))
                                    (process-live-p other)
                                    (rexel--write-earliest other)))
                             (process-list))))
      (rexel--ssh-http-finish tunnel "the ssh tunnel was stopped"))))

(defun rexel--ssh-http-close-all ()
  "Stop every ssh tunnel, for an exiting Emacs."
  (mapc #'rexel--ssh-http-close (mapcar #'car rexel--ssh-http-tunnels)))

(provide 'rexel-ssh-http)
;;; rexel-ssh-http.el ends here
