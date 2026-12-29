pub use ironrdp_rdpsnd::server::{RdpsndServerHandler, RdpsndServerMessage, RdpsndTransport};

use crate::ServerEventSender;

pub trait SoundServerFactory: ServerEventSender {
    fn build_backend(&self) -> Box<dyn RdpsndServerHandler>;

    /// The virtual channel that carries audio output, asked once per connection.
    ///
    /// With [`RdpsndTransport::Dynamic`], the server offers `AUDIO_PLAYBACK_DVC` and starts the `RDPSND` static channel only when the client declines it or did not join `DRDYNVC`.
    /// The default is [`RdpsndTransport::Static`].
    fn transport(&self) -> RdpsndTransport {
        RdpsndTransport::Static
    }
}
