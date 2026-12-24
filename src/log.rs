macro_rules! log_info {
    ($($arg:tt)*) => {
        println!("[rustunnel] {}", format_args!($($arg)*))
    };
}

macro_rules! log_warn {
    ($($arg:tt)*) => {
        eprintln!("[rustunnel] WARN {}", format_args!($($arg)*))
    };
}

pub(crate) use {log_info, log_warn};
