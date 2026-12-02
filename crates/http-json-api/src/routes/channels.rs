//! Authorization rules for private broadcast channels.

use laravel::broadcast::Channels;

/// Registers the private example channel with an unconditional authorization callback.
pub fn routes(channel: &mut Channels) {
    channel.private("example-channel", async || true);
}
