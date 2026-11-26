//! View modules. Each view is a free function taking the shared [`Cx`].

use crate::model::Model;
use crate::state::UiState;
use crate::transport::Transport;

pub mod add_source_modal;
pub mod left_inspector;
pub mod logs_view;
pub mod menu_bar;
pub mod process_matrix;
pub mod right_canvas;
pub mod routing_view;
pub mod sparkline;
pub mod ticker;
pub mod upstream_view;

/// Everything a view may read or mutate during one frame.
pub struct Cx<'a> {
    pub model: &'a mut Model,
    pub st: &'a mut UiState,
    pub tp: &'a Transport,
    pub tz: i64,
}
