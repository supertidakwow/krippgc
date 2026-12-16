//! Report input consumed separately from successful authentication and publication.
use std::{
    fs::File,
    io::{self, IsTerminal, Read},
    path::Path,
};

pub(super) struct Progress {
    file: File,
    total: u64,
    read: u64,
    step: u64,
}

impl Progress {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let total = file.metadata()?.len();
        Ok(Self {
            file,
            total,
            read: 0,
            step: 0,
        })
    }
}

impl Read for Progress {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.read += n as u64;
        if self.total >= 8 * 1024 * 1024 {
            let step = self.read.saturating_mul(10) / self.total;
            if step > self.step && io::stderr().is_terminal() {
                self.step = step;
                eprintln!(
                    "Terbaca {}%  |  {} dari {} byte",
                    (step * 10).min(100),
                    self.read,
                    self.total
                );
            }
        }
        Ok(n)
    }
}
