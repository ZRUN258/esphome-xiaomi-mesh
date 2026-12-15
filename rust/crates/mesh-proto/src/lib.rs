//! Complete SIG BLE Mesh (1.0/2.0) Network, Lower/Upper Transport (SAR), Access (`0x038F` MIoT + SIG),
//! MiBeacon EID semantic decoding, ESPHome `:6053` adv pre-filtering, and proximity room routing.

pub mod access;
pub mod crypto;
pub mod mibeacon;
pub mod net_pdu;
pub mod proximity;
pub mod runtime_core;
pub mod transport;

pub use mesh_core::{esphome, BleMeshEngine};
pub use mesh_nostd::{encode_mesh_adv_ltv, validate_mesh_pdu, AdvFrame, TxBurstScheduler};
