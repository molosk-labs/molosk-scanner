//! Asks for a secret on the terminal without showing what is typed.

use std::io::{self, BufRead, Write};

/// Turns the echo of the terminal off and gives it back when dropped, even on an error.
struct NoEcho(imp::Saved);

impl NoEcho {
    fn start() -> Option<NoEcho> {
        imp::echo_off().map(NoEcho)
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        imp::restore(&self.0);
    }
}

/// Shows `label` and reads one line from the terminal with the echo turned off.
/// If the echo cannot be turned off, nothing is read: a token is never typed in the open.
pub fn secret(label: &str) -> io::Result<String> {
    eprint!("{label}: ");
    io::stderr().flush()?;
    let Some(guard) = NoEcho::start() else {
        eprintln!();
        return Err(io::Error::other("the terminal echo could not be turned off"));
    };
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line);
    drop(guard);
    // the Enter typed by the user was not echoed
    eprintln!();
    read.map(|_| line)
}

#[cfg(unix)]
mod imp {
    pub type Saved = libc::termios;

    pub fn echo_off() -> Option<Saved> {
        // SAFETY: `termios` is plain data filled in by tcgetattr; descriptor 0 is the standard input.
        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut term) != 0 {
                return None;
            }
            let saved = term;
            term.c_lflag &= !libc::ECHO;
            (libc::tcsetattr(0, libc::TCSANOW, &term) == 0).then_some(saved)
        }
    }

    pub fn restore(saved: &Saved) {
        // SAFETY: gives back the settings read by tcgetattr above.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, saved);
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    pub type Saved = u32;

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(id: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }

    pub fn echo_off() -> Option<Saved> {
        // SAFETY: documented console calls on the process's own standard input handle.
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0u32;
            if GetConsoleMode(handle, &mut mode) == 0 {
                return None;
            }
            (SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) != 0).then_some(mode)
        }
    }

    pub fn restore(saved: &Saved) {
        // SAFETY: gives back the mode read by GetConsoleMode above.
        unsafe {
            SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), *saved);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub type Saved = ();

    pub fn echo_off() -> Option<Saved> {
        None
    }

    pub fn restore(_: &Saved) {}
}
