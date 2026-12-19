//! 本机 `127.0.0.1:0` 实时监看与人工接管 HTTP/WebSocket 服务。

mod auth_prompt;
mod http;
pub mod server;
pub mod ws;

pub use server::LocalViewerServer;
