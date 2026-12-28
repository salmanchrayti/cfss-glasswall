//! Read the broker's state and list what it will accept.
//! Run on Windows: `cargo run -p cfss-client --example status`

use cfss_client::BrokerClient;
use cfss_ipc::{Availability, MessageType};

fn main() -> Result<(), cfss_client::ClientError> {
    let status = BrokerClient::connect()?.get_broker_status()?;
    println!(
        "broker {} protocol {} state {:?}",
        status.broker_version, status.protocol_version, status.state
    );
    for op in status.operations {
        let Some(name) = MessageType::from_u16(op.msg_type) else {
            continue; // newer broker: ignore operations we do not know
        };
        let usable = op.availability == Availability::Enabled;
        println!("{name:?}: {:?} (usable: {usable})", op.availability);
    }
    Ok(())
}
