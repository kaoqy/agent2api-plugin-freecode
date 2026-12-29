//! 最小 gzip 编码（stored / 未压缩 deflate 块）。
//!
//! freecode rc.2043 的 resumable 协议要求请求体 `content-encoding: gzip`；
//! 这里用合法但最简单的 gzip 格式（RFC 1952 + RFC 1951 的 BTYPE=00 存储块），
//! 不引入额外依赖，上游 zlib 可正常解压。

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn gzip(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 64 + input.len() / 65535 * 5);
    // RFC 1952 头：ID1 ID2 CM=8 FLG=0 MTIME=0 XFL=0 OS=255(unknown)
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    // deflate 存储块（每块最多 65535 字节）
    let mut offset = 0usize;
    loop {
        let remaining = input.len().saturating_sub(offset);
        let take = remaining.min(65535);
        let last = take == remaining;
        out.push(if last { 0x01 } else { 0x00 }); // BFINAL | BTYPE=00
        let len = take as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(&input[offset..offset + take]);
        offset += take;
        if last {
            break;
        }
    }
    // 尾部：CRC32 + ISIZE（均小端）
    out.extend_from_slice(&crc32(input).to_le_bytes());
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
    out
}
