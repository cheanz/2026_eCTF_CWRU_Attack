//! Protocol definitions for eCTF 2026 firmware communication
//!
//! This crate defines C-compatible packet structures for interfacing with
//! target firmware. All structs use #[repr(C)] for binary compatibility.

use serde::{Deserialize, Serialize};

/// Maximum packet payload size
pub const MAX_PAYLOAD_SIZE: usize = 256;

/// Packet types used in the protocol
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketType {
    Ping = 0x01,
    Auth = 0x02,
    Command = 0x03,
    Data = 0x04,
    Response = 0x05,
    Error = 0xFF,
}

/// Standard packet header
#[repr(C)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PacketHeader {
    pub magic: u32,        // Expected: 0xDEADBEEF
    pub packet_type: u8,
    pub length: u16,
    pub checksum: u8,
}

/// Full packet structure
#[repr(C)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    pub header: PacketHeader,
    pub payload: [u8; MAX_PAYLOAD_SIZE],
}

impl Packet {
    /// Create a new packet with the given type and payload
    pub fn new(packet_type: PacketType, payload: &[u8]) -> Self {
        let mut packet = Packet {
            header: PacketHeader {
                magic: 0xDEADBEEF,
                packet_type: packet_type as u8,
                length: payload.len() as u16,
                checksum: 0,
            },
            payload: [0u8; MAX_PAYLOAD_SIZE],
        };
        
        let len = payload.len().min(MAX_PAYLOAD_SIZE);
        packet.payload[..len].copy_from_slice(&payload[..len]);
        packet.header.checksum = packet.calculate_checksum();
        
        packet
    }

    /// Calculate packet checksum
    fn calculate_checksum(&self) -> u8 {
        let mut sum: u8 = 0;
        sum = sum.wrapping_add((self.header.magic >> 24) as u8);
        sum = sum.wrapping_add((self.header.magic >> 16) as u8);
        sum = sum.wrapping_add((self.header.magic >> 8) as u8);
        sum = sum.wrapping_add(self.header.magic as u8);
        sum = sum.wrapping_add(self.header.packet_type);
        sum = sum.wrapping_add((self.header.length >> 8) as u8);
        sum = sum.wrapping_add(self.header.length as u8);
        
        for i in 0..self.header.length as usize {
            sum = sum.wrapping_add(self.payload[i]);
        }
        
        sum
    }

    /// Verify packet checksum
    pub fn verify_checksum(&self) -> bool {
        self.header.checksum == self.calculate_checksum()
    }

    /// Convert packet to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.header.magic.to_le_bytes());
        bytes.push(self.header.packet_type);
        bytes.extend_from_slice(&self.header.length.to_le_bytes());
        bytes.push(self.header.checksum);
        bytes.extend_from_slice(&self.payload[..self.header.length as usize]);
        bytes
    }

    /// Parse packet from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 8 {
            return Err("Packet too short");
        }

        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let packet_type = bytes[4];
        let length = u16::from_le_bytes([bytes[5], bytes[6]]);
        let checksum = bytes[7];

        if length as usize > MAX_PAYLOAD_SIZE {
            return Err("Payload too large");
        }

        let mut payload = [0u8; MAX_PAYLOAD_SIZE];
        let data_end = 8 + length as usize;
        if bytes.len() < data_end {
            return Err("Incomplete packet");
        }
        payload[..length as usize].copy_from_slice(&bytes[8..data_end]);

        Ok(Packet {
            header: PacketHeader {
                magic,
                packet_type,
                length,
                checksum,
            },
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_creation() {
        let payload = b"test";
        let packet = Packet::new(PacketType::Ping, payload);
        assert_eq!(packet.header.length, 4);
        assert!(packet.verify_checksum());
    }

    #[test]
    fn test_packet_serialization() {
        let payload = b"hello";
        let packet = Packet::new(PacketType::Command, payload);
        let bytes = packet.to_bytes();
        let parsed = Packet::from_bytes(&bytes).unwrap();
        assert_eq!(packet.header.length, parsed.header.length);
        assert_eq!(&packet.payload[..5], &parsed.payload[..5]);
    }
}
