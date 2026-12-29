use std::io;
use std::mem;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    Term,
    Int,
    Hup,
}

static SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_signal(sig: libc::c_int) {
    let byte: u8 = match sig {
        libc::SIGTERM => b'T',
        libc::SIGINT => b'I',
        libc::SIGHUP => b'H',
        _ => return,
    };
    let fd = SIGNAL_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: Save/restore errno around async-signal-safe `write` on a
        // non-blocking pipe fd with a 1-byte stack buffer.
        unsafe {
            let errno_ptr = libc::__errno_location();
            let saved_errno = *errno_ptr;
            libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1);
            *errno_ptr = saved_errno;
        }
    }
}

fn install_handler(sig: libc::c_int) -> io::Result<libc::sigaction> {
    // SAFETY: `sigaction` structs are plain C structs zeroed before use.
    unsafe {
        let mut act: libc::sigaction = mem::zeroed();
        act.sa_sigaction = handle_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&raw mut act.sa_mask);
        act.sa_flags = libc::SA_RESTART;

        let mut old: libc::sigaction = mem::zeroed();
        if libc::sigaction(sig, &raw const act, &raw mut old) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(old)
    }
}

fn restore_handler(sig: libc::c_int, old: &libc::sigaction) {
    // SAFETY: `old` was returned by a prior successful `libc::sigaction` call.
    unsafe {
        let _ = libc::sigaction(sig, old, std::ptr::null_mut());
    }
}

pub struct SignalPipe {
    read_fd: RawFd,
    write_fd: RawFd,
    prev_term: libc::sigaction,
    prev_int: libc::sigaction,
    prev_hup: libc::sigaction,
}

impl SignalPipe {
    pub fn new() -> io::Result<Self> {
        let mut fds = [-1 as RawFd; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe2`.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let read_fd = fds[0];
        let write_fd = fds[1];

        if SIGNAL_WRITE_FD
            .compare_exchange(-1, write_fd, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            // SAFETY: `read_fd` and `write_fd` are valid open fds from `pipe2`.
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "SignalPipe is already active in this process",
            ));
        }

        let prev_term = match install_handler(libc::SIGTERM) {
            Ok(old) => old,
            Err(e) => {
                SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
                // SAFETY: `read_fd` and `write_fd` are valid open fds from `pipe2`.
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                return Err(e);
            }
        };

        let prev_int = match install_handler(libc::SIGINT) {
            Ok(old) => old,
            Err(e) => {
                restore_handler(libc::SIGTERM, &prev_term);
                SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
                // SAFETY: `read_fd` and `write_fd` are valid open fds from `pipe2`.
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                return Err(e);
            }
        };

        let prev_hup = match install_handler(libc::SIGHUP) {
            Ok(old) => old,
            Err(e) => {
                restore_handler(libc::SIGINT, &prev_int);
                restore_handler(libc::SIGTERM, &prev_term);
                SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
                // SAFETY: `read_fd` and `write_fd` are valid open fds from `pipe2`.
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                return Err(e);
            }
        };

        Ok(Self {
            read_fd,
            write_fd,
            prev_term,
            prev_int,
            prev_hup,
        })
    }

    pub fn read_fd(&self) -> RawFd {
        self.read_fd
    }

    pub fn drain_events(&self) -> Vec<SignalEvent> {
        let mut events = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: `self.read_fd` is a valid non-blocking pipe fd and `buf` is a valid buffer.
            let n = unsafe {
                libc::read(
                    self.read_fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n > 0 {
                for &b in &buf[..n as usize] {
                    match b {
                        b'T' => events.push(SignalEvent::Term),
                        b'I' => events.push(SignalEvent::Int),
                        b'H' => events.push(SignalEvent::Hup),
                        _ => {}
                    }
                }
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
        events
    }
}

impl Drop for SignalPipe {
    fn drop(&mut self) {
        // Disarm the fd before restoring handlers and closing the pipe.
        SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
        restore_handler(libc::SIGHUP, &self.prev_hup);
        restore_handler(libc::SIGINT, &self.prev_int);
        restore_handler(libc::SIGTERM, &self.prev_term);
        std::sync::atomic::fence(Ordering::SeqCst);
        // SAFETY: `read_fd` and `write_fd` are owned by `SignalPipe` and closed once on drop.
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

pub fn poll_fds(fds: &[RawFd], timeout_ms: i32) -> io::Result<Vec<bool>> {
    let mut pollfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    if pollfds.is_empty() {
        return Ok(Vec::new());
    }
    // SAFETY: `pollfds` is a valid contiguous slice of `libc::pollfd` structs.
    let rc = unsafe {
        libc::poll(
            pollfds.as_mut_ptr(),
            pollfds.len() as libc::nfds_t,
            timeout_ms,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            return Ok(vec![false; fds.len()]);
        }
        return Err(err);
    }
    Ok(pollfds
        .iter()
        .map(|p| (p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0)
        .collect())
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a valid open file descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn send_pgid_signal(pgid: i32, sig: i32) {
    if pgid <= 0 {
        return;
    }
    // SAFETY: Sending a signal to a positive process group (`-pgid`) is valid; ESRCH is ignored.
    unsafe {
        let _ = libc::kill(-pgid, sig);
    }
}
