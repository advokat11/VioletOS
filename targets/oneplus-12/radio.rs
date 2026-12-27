//! OnePlus 12 (SM8650 / "waffle") Radio service.
#[cfg(waffle_wlan)]
#[path = "wlan/mod.rs"]
mod wlan;
#[cfg(waffle_wlan)]
pub use wlan::service::run;

#[cfg(not(waffle_wlan))]
#[path = "../../services/radio/process.rs"]
mod stub;
#[cfg(not(waffle_wlan))]
pub use stub::run;
