//! TLS Extended Key Update for QUIC.
//!
//! This implements the post-handshake key update of
//! [draft-ietf-tls-extended-key-update](https://datatracker.ietf.org/doc/draft-ietf-tls-extended-key-update/)
//! as used by
//! [draft-ietf-quic-extended-key-update](https://datatracker.ietf.org/doc/draft-ietf-quic-extended-key-update/).
//!
//! Support is negotiated during the handshake via the `extended_key_update` TLS flag (see
//! [`crate::msgs::handshake::TlsFlags`]). Afterwards, either peer may initiate an update by
//! sending an `ExtendedKeyUpdate(key_update_request)` carrying a fresh `KeyShareEntry` in a QUIC
//! CRYPTO frame; the responder answers with `key_update_response`. Both sides then derive new
//! application traffic secrets from the freshly established (EC)DHE secret, following the key
//! schedule in Section 7 of the TLS draft.
//!
//! The `new_key_update` subtype is not used in QUIC: the QUIC Key Phase bit drives the switch to
//! the new keys instead (see the quinn-proto connection state machine). This module therefore only
//! performs the request/response exchange and the traffic-secret derivation, exposing the new
//! packet keys through the QUIC API.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::Side;
use crate::common_state::CommonState;
use crate::crypto::ActiveKeyExchange;
use crate::crypto::tls13::OkmBlock;
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::codec::Codec;
use crate::msgs::handshake::{
    ExtendedKeyUpdatePayload, HandshakeMessagePayload, HandshakePayload, KeyShareEntry,
};
use crate::quic::{Secrets, Version};
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::hkdf_expand_label_block;

/// Per-connection state for the QUIC extended key update, stored in [`crate::quic::Quic`].
pub(crate) struct QuicEku {
    suite: &'static Tls13CipherSuite,
    version: Version,
    side: Side,
    /// `Derive-Secret(MainSecret_N, "derived", "")`, used as the salt for the next HKDF-Extract.
    ///
    /// Initialised from the handshake main secret and refreshed on every update so that each
    /// generation is cryptographically chained to the previous one.
    next_salt: OkmBlock,
    /// Initiator state: our ephemeral key exchange together with the encoded
    /// `key_update_request` message, retained until the matching response arrives.
    pending: Option<(Box<dyn ActiveKeyExchange>, Vec<u8>)>,
    /// Whether a locally-initiated exchange is awaiting its response.
    in_progress: bool,
    /// A completed exchange's new traffic secrets, awaiting collection, plus whether this
    /// endpoint initiated the exchange.
    completed: Option<(Secrets, bool)>,
}

impl QuicEku {
    /// Create the state once the handshake has established the main secret.
    ///
    /// `next_salt` must be `Derive-Secret(main_secret, "derived", "")`.
    pub(crate) fn new(
        suite: &'static Tls13CipherSuite,
        version: Version,
        side: Side,
        next_salt: OkmBlock,
    ) -> Self {
        Self {
            suite,
            version,
            side,
            next_salt,
            pending: None,
            in_progress: false,
            completed: None,
        }
    }

    /// Whether an exchange initiated by this endpoint is still in flight.
    pub(crate) fn in_progress(&self) -> bool {
        self.in_progress || self.pending.is_some()
    }

    /// Take the result of a completed exchange, if any.
    pub(crate) fn take_completed(&mut self) -> Option<(Secrets, bool)> {
        self.completed.take()
    }

    /// Derive the next generation of application traffic secrets (TLS draft Section 7):
    ///
    /// ```text
    /// main_secret_{N+1} = HKDF-Extract(salt = Derive-Secret(main_N, "derived", ""), IKM = (EC)DHE)
    /// {c,s} ap traffic_{N+1} = Derive-Secret(main_{N+1}, "{c,s} ap traffic", req || resp)
    /// ```
    fn derive(&mut self, ecdhe: &[u8], req: &[u8], resp: &[u8]) -> Secrets {
        let suite = self.suite;
        let hash = suite.common.hash_provider;

        // context = Transcript-Hash(ExtendedKeyUpdate(request) || ExtendedKeyUpdate(response))
        let mut ctx = hash.start();
        ctx.update(req);
        ctx.update(resp);
        let context = ctx.finish();

        let main = suite
            .hkdf_provider
            .extract_from_secret(Some(self.next_salt.as_ref()), ecdhe);

        let client = hkdf_expand_label_block(main.as_ref(), b"c ap traffic", context.as_ref());
        let server = hkdf_expand_label_block(main.as_ref(), b"s ap traffic", context.as_ref());

        // Chain to the following update: salt_{N+1} = Derive-Secret(main_{N+1}, "derived", "").
        let empty_hash = hash
            .algorithm()
            .hash_for_empty_input()
            .unwrap_or_else(|| hash.start().finish());
        self.next_salt = hkdf_expand_label_block(main.as_ref(), b"derived", empty_hash.as_ref());

        Secrets::new(
            client,
            server,
            suite,
            suite
                .quic
                .expect("QUIC suites always provide a QUIC algorithm"),
            self.side,
            self.version,
        )
    }
}

/// Encode an `ExtendedKeyUpdate` as a complete TLS handshake message (the form used both on the
/// wire and as transcript input for the key schedule).
fn encode_message(payload: ExtendedKeyUpdatePayload) -> Vec<u8> {
    let mut bytes = Vec::new();
    HandshakeMessagePayload(HandshakePayload::ExtendedKeyUpdate(payload)).encode(&mut bytes);
    bytes
}

/// Begin an extended key update as the initiator, queueing a `key_update_request`.
///
/// Returns `true` if a request was queued, `false` if the extension is not negotiated or an
/// update is already in progress.
pub(crate) fn initiate(common: &mut CommonState) -> Result<bool, Error> {
    if !common.extended_key_update_negotiated {
        return Ok(false);
    }
    let Some(kxg) = common.negotiated_key_exchange_group() else {
        return Ok(false);
    };
    match &common.quic.eku {
        Some(eku) if !eku.in_progress() && eku.completed.is_none() => {}
        _ => return Ok(false),
    }

    let kx = kxg.start()?;
    let entry = KeyShareEntry::new(kxg.name(), kx.pub_key());
    let request = encode_message(ExtendedKeyUpdatePayload::Request(entry));
    common
        .quic
        .hs_queue
        .push_back((true, request.clone()));

    let eku = common
        .quic
        .eku
        .as_mut()
        .expect("checked above");
    eku.pending = Some((kx, request));
    eku.in_progress = true;
    Ok(true)
}

/// Handle an incoming `ExtendedKeyUpdate` post-handshake message.
pub(crate) fn handle_message(
    common: &mut CommonState,
    payload: ExtendedKeyUpdatePayload,
) -> Result<(), Error> {
    if !common.extended_key_update_negotiated || common.quic.eku.is_none() {
        return Err(common.send_fatal_alert(
            AlertDescription::UnexpectedMessage,
            PeerMisbehaved::UnexpectedExtendedKeyUpdate,
        ));
    }

    let Some(kxg) = common.negotiated_key_exchange_group() else {
        return Err(common.send_fatal_alert(
            AlertDescription::UnexpectedMessage,
            PeerMisbehaved::UnexpectedExtendedKeyUpdate,
        ));
    };

    match payload {
        ExtendedKeyUpdatePayload::Request(entry) => {
            // Responder: the group MUST match the one negotiated during the handshake.
            if entry.group != kxg.name() {
                return Err(common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::ExtendedKeyUpdateGroupMismatch,
                ));
            }

            // Clash handling (draft-ietf-tls-extended-key-update Section 5,
            // draft-ietf-quic-extended-key-update Section 4): if we have our own
            // `key_update_request` in flight, the request whose `key_exchange` value has the
            // lower lexicographic order MUST be ignored, so that the two crossing requests do
            // not advance the keys by two generations. Both peers compare the same pair of key
            // shares and therefore agree on which request survives.
            let clash = common
                .quic
                .eku
                .as_ref()
                .and_then(|eku| eku.pending.as_ref())
                .map(|(our_kx, _)| {
                    entry
                        .payload
                        .0
                        .as_slice()
                        .cmp(our_kx.pub_key())
                });
            match clash {
                // Their request is lower: ignore it and keep ours pending.
                Some(Ordering::Less) => return Ok(()),
                // Equal shares are impossible for genuine ephemeral keys: protocol violation.
                Some(Ordering::Equal) => {
                    return Err(common.send_fatal_alert(
                        AlertDescription::UnexpectedMessage,
                        PeerMisbehaved::UnexpectedExtendedKeyUpdate,
                    ));
                }
                // Our request is lower: drop ours and respond to theirs as the responder.
                Some(Ordering::Greater) => {
                    if let Some(eku) = common.quic.eku.as_mut() {
                        eku.pending = None;
                        eku.in_progress = false;
                    }
                }
                // No request of our own in flight: ordinary responder.
                None => {}
            }

            let kx = kxg.start()?;
            let response_entry = KeyShareEntry::new(kxg.name(), kx.pub_key());
            let shared = kx.complete(&entry.payload.0)?;

            let request = encode_message(ExtendedKeyUpdatePayload::Request(entry));
            let response = encode_message(ExtendedKeyUpdatePayload::Response(response_entry));
            common
                .quic
                .hs_queue
                .push_back((true, response.clone()));

            let eku = common
                .quic
                .eku
                .as_mut()
                .expect("checked above");
            let secrets = eku.derive(shared.secret_bytes(), &request, &response);
            eku.completed = Some((secrets, false));
        }
        ExtendedKeyUpdatePayload::Response(entry) => {
            // Initiator: match the response against our in-flight request.
            let Some((kx, request)) = common
                .quic
                .eku
                .as_mut()
                .expect("checked above")
                .pending
                .take()
            else {
                return Err(common.send_fatal_alert(
                    AlertDescription::UnexpectedMessage,
                    PeerMisbehaved::UnexpectedExtendedKeyUpdate,
                ));
            };
            if entry.group != kx.group() {
                return Err(common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::ExtendedKeyUpdateGroupMismatch,
                ));
            }
            let shared = kx.complete(&entry.payload.0)?;
            let response = encode_message(ExtendedKeyUpdatePayload::Response(entry));

            let eku = common
                .quic
                .eku
                .as_mut()
                .expect("checked above");
            let secrets = eku.derive(shared.secret_bytes(), &request, &response);
            eku.completed = Some((secrets, true));
            eku.in_progress = false;
        }
        ExtendedKeyUpdatePayload::NewKeyUpdate => {
            // QUIC uses the Key Phase bit instead of new_key_update.
            return Err(common.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::UnexpectedExtendedKeyUpdate,
            ));
        }
    }

    Ok(())
}
