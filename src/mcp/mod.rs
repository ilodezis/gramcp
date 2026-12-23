pub mod http;
pub mod prompts;
pub mod resources;
pub mod server;
pub mod stdio;
mod upload;

pub use http::{
    MAX_MCP_BODY_BYTES, build_router, build_router_multi, serve_http, serve_http_multi,
};
pub use server::GramcpServer;
pub use stdio::{serve_io, serve_io_registry, serve_stdio, serve_stdio_registry};
