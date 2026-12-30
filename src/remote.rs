//! Per-container web remote display support.
//!
//! The session host captures the active sandbox desktop and builds RFB-style framebuffer
//! updates containing only changed 64x64 tiles (or one full frame when most tiles changed).
//! Each rectangle's RGB24 pixels are compressed losslessly with zlib. `huskd` pushes these
//! updates over an authenticated WebSocket and accepts JSON input batches on the same socket.

use std::io::Write;

pub const REMOTE_TOKEN_TTL_MS: u64 = 60 * 60 * 1000;
pub const REMOTE_IDLE_TIMEOUT_MS: u64 = 30 * 60 * 1000;
pub const REMOTE_FRAME_INTERVAL_MS: u64 = 80;
pub const REMOTE_PAGE_PATH: &str = "/remote";
pub const REMOTE_TILE_SIZE: usize = 64;
pub const REMOTE_ENCODING_ZLIB_RGB: u32 = 0x4855_5A31;

pub fn remote_url(api_bind: &str, remote_base_url: &str, profile_id: &str) -> String {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    let segment = remote_url_segment(profile_id);
    let base = remote_base_url.trim().trim_end_matches('/');
    if !base.is_empty() {
        return format!("{base}/remote/{segment}");
    }
    if let Ok(addr) = api_bind.parse::<SocketAddr>() {
        let mut ip = addr.ip();
        if ip.is_unspecified() {
            ip = UdpSocket::bind("0.0.0.0:0")
                .and_then(|socket| {
                    socket.connect("192.0.2.1:80")?;
                    Ok(socket.local_addr()?.ip())
                })
                .ok()
                .filter(
                    |ip| matches!(ip, IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified()),
                )
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        return format!(
            "http://{}/remote/{segment}",
            SocketAddr::new(ip, addr.port())
        );
    }
    format!("http://{}/remote/{segment}", api_bind.trim_end_matches('/'))
}

fn remote_url_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// Builds an RFB-style FramebufferUpdate message:
/// `[0, 0, numRects u16]` followed by rectangles
/// `[x u16, y u16, width u16, height u16, encoding u32, dataLen u32, zlib(RGB24)]`.
/// `previous` is the previous full BGRA capture; `None` or a dimension mismatch sends a full
/// frame. Returns `changed = false` with an empty buffer when no tile differs.
pub fn encode_framebuffer_update(
    previous: Option<&[u8]>,
    width: u32,
    height: u32,
    bgra: &[u8],
) -> Result<(Vec<u8>, bool), String> {
    let width_usize = width as usize;
    let height_usize = height as usize;
    let expected = width_usize
        .checked_mul(height_usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| "desktop dimensions overflow".to_string())?;
    if width == 0 || height == 0 || bgra.len() < expected {
        return Err("invalid desktop bitmap dimensions".into());
    }
    let mut rectangles: Vec<(u16, u16, u16, u16, Vec<u8>)> = Vec::new();
    let can_diff = previous.is_some_and(|frame| frame.len() == expected);
    if !can_diff {
        let rgb = bgra_region_to_rgb(bgra, width_usize, 0, 0, width_usize, height_usize);
        rectangles.push((0, 0, width as u16, height as u16, compress_rgb(&rgb)?));
    } else {
        let previous = previous.unwrap_or_default();
        let tile_count =
            width_usize.div_ceil(REMOTE_TILE_SIZE) * height_usize.div_ceil(REMOTE_TILE_SIZE);
        let mut changed_tiles: Vec<(usize, usize, usize, usize)> = Vec::new();
        let mut y = 0;
        while y < height_usize {
            let tile_height = (height_usize - y).min(REMOTE_TILE_SIZE);
            let mut x = 0;
            while x < width_usize {
                let tile_width = (width_usize - x).min(REMOTE_TILE_SIZE);
                if tile_differs(previous, bgra, width_usize, x, y, tile_width, tile_height) {
                    changed_tiles.push((x, y, tile_width, tile_height));
                }
                x += tile_width;
            }
            y += tile_height;
        }
        if changed_tiles.is_empty() {
            return Ok((Vec::new(), false));
        }
        // For dense changes, one full-frame rectangle compresses better than many tiny ones.
        if changed_tiles.len() * 2 > tile_count {
            let rgb = bgra_region_to_rgb(bgra, width_usize, 0, 0, width_usize, height_usize);
            rectangles.push((0, 0, width as u16, height as u16, compress_rgb(&rgb)?));
        } else {
            for (x, y, tile_width, tile_height) in changed_tiles {
                let rgb = bgra_region_to_rgb(bgra, width_usize, x, y, tile_width, tile_height);
                rectangles.push((
                    x as u16,
                    y as u16,
                    tile_width as u16,
                    tile_height as u16,
                    compress_rgb(&rgb)?,
                ));
            }
        }
    }
    if rectangles.len() > u16::MAX as usize {
        return Err("too many framebuffer rectangles".into());
    }
    let mut packet = Vec::new();
    packet.push(0);
    packet.push(0);
    packet.extend_from_slice(&(rectangles.len() as u16).to_be_bytes());
    for (x, y, rect_width, rect_height, data) in rectangles {
        packet.extend_from_slice(&x.to_be_bytes());
        packet.extend_from_slice(&y.to_be_bytes());
        packet.extend_from_slice(&rect_width.to_be_bytes());
        packet.extend_from_slice(&rect_height.to_be_bytes());
        packet.extend_from_slice(&REMOTE_ENCODING_ZLIB_RGB.to_be_bytes());
        packet.extend_from_slice(&(data.len() as u32).to_be_bytes());
        packet.extend_from_slice(&data);
    }
    Ok((packet, true))
}

fn tile_differs(
    previous: &[u8],
    current: &[u8],
    width: usize,
    x: usize,
    y: usize,
    tile_width: usize,
    tile_height: usize,
) -> bool {
    for row in y..y + tile_height {
        let start = (row * width + x) * 4;
        let end = start + tile_width * 4;
        if previous[start..end] != current[start..end] {
            return true;
        }
    }
    false
}

fn bgra_region_to_rgb(
    bgra: &[u8],
    width: usize,
    x: usize,
    y: usize,
    region_width: usize,
    region_height: usize,
) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(region_width * region_height * 3);
    for row in y..y + region_height {
        for column in x..x + region_width {
            let index = (row * width + column) * 4;
            rgb.push(bgra[index + 2]);
            rgb.push(bgra[index + 1]);
            rgb.push(bgra[index]);
        }
    }
    rgb
}

fn compress_rgb(rgb: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(rgb)
        .map_err(|error| format!("cannot compress remote desktop frame: {error}"))?;
    encoder
        .finish()
        .map_err(|error| format!("cannot finish remote desktop frame: {error}"))
}

/// Cheap content hash used by the session worker to skip unchanged frames.
pub fn frame_hash(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_frame_update_contains_zlib_rgb_rectangle() {
        let (width, height) = (4u32, 2u32);
        let mut bgra = vec![0u8; (width * height * 4) as usize];
        for index in (0..bgra.len()).step_by(4) {
            bgra[index..index + 4].copy_from_slice(&[10, 20, 200, 0]);
        }
        let (packet, changed) = encode_framebuffer_update(None, width, height, &bgra).unwrap();
        assert!(changed);
        assert_eq!(&packet[..4], &[0, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 0);
        assert_eq!(u16::from_be_bytes([packet[8], packet[9]]), 4);
        assert_eq!(u16::from_be_bytes([packet[10], packet[11]]), 2);
        assert_eq!(&packet[12..16], &REMOTE_ENCODING_ZLIB_RGB.to_be_bytes());
        let length = u32::from_be_bytes([packet[16], packet[17], packet[18], packet[19]]) as usize;
        assert_eq!(length, packet.len() - 20);
        let mut decoder = flate2::read::ZlibDecoder::new(&packet[20..]);
        let mut rgb = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut rgb).unwrap();
        assert_eq!(rgb.len(), 4 * 2 * 3);
        assert_eq!(&rgb[..3], &[200, 20, 10]);
        assert_eq!(&rgb[3..6], &[200, 20, 10]);
    }

    #[test]
    fn tile_update_sends_only_changed_region() {
        let (width, height) = (128u32, 64u32);
        let original = vec![0u8; (width * height * 4) as usize];
        let mut changed = original.clone();
        changed[(5 * width as usize + 7) * 4] = 255;
        let (packet, changed_flag) =
            encode_framebuffer_update(Some(&original), width, height, &changed).unwrap();
        assert!(changed_flag);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 1);
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 0);
        assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 0);
        assert_eq!(u16::from_be_bytes([packet[8], packet[9]]), 64);
        assert_eq!(u16::from_be_bytes([packet[10], packet[11]]), 64);
        let (unchanged, changed_flag) =
            encode_framebuffer_update(Some(&original), width, height, &original).unwrap();
        assert!(unchanged.is_empty());
        assert!(!changed_flag);
    }

    #[test]
    fn invalid_dimensions_are_rejected() {
        assert!(encode_framebuffer_update(None, 0, 10, &[]).is_err());
        assert!(encode_framebuffer_update(None, 10, 10, &[0u8; 16]).is_err());
    }

    #[test]
    fn frame_hash_distinguishes_content() {
        assert_ne!(frame_hash(b"abc"), frame_hash(b"abd"));
        assert_eq!(frame_hash(b"abc"), frame_hash(b"abc"));
    }
}
