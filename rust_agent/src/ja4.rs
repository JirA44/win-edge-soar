use std::fmt::Write as _;

pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = std::cmp::min(64 - self.buffer_len, data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buffer_len != 56 {
            self.update(&[0x00]);
        }
        let mut block = self.buffer;
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        self.compress(&block);
        let mut out = [0u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for index in 0..16 {
            w[index] = u32::from_be_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7) ^ w[index - 15].rotate_right(18) ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17) ^ w[index - 2].rotate_right(19) ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{:02x}", byte);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

pub fn truncated_hash(data: &[u8]) -> String {
    sha256_hex(data)[..12].to_string()
}

pub struct ClientHello {
    pub version: u16,
    pub sni: Option<String>,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub alpn: Vec<String>,
    pub sig_algs: Vec<u16>,
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    if offset + 2 > data.len() {
        return None;
    }
    Some(u16::from_be_bytes([data[offset], data[offset + 1]]))
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a
}

pub fn parse_client_hello(payload: &[u8]) -> Option<ClientHello> {
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let _record_len = read_u16(payload, 3)? as usize;
    let handshake_type = payload[5];
    if handshake_type != 0x01 {
        return None;
    }
    let handshake_len = ((payload[6] as usize) << 16)
        | ((payload[7] as usize) << 8)
        | payload[8] as usize;
    let end = std::cmp::min(payload.len(), 9 + handshake_len);
    if end > payload.len() {
        return None;
    }
    let body = &payload[9..end];
    if body.len() < 34 {
        return None;
    }
    let version = read_u16(body, 0)?;
    let mut cursor = 34usize;
    if cursor >= body.len() {
        return None;
    }
    let session_id_len = body[cursor] as usize;
    cursor += 1 + session_id_len;
    if cursor + 2 > body.len() {
        return None;
    }
    let cipher_len = read_u16(body, cursor)? as usize;
    cursor += 2;
    if cursor + cipher_len > body.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    for chunk in body[cursor..cursor + cipher_len].chunks_exact(2) {
        let value = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(value) {
            ciphers.push(value);
        }
    }
    cursor += cipher_len;
    if cursor + 1 > body.len() {
        return None;
    }
    let compression_len = body[cursor] as usize;
    cursor += 1 + compression_len;
    if cursor + 2 > body.len() {
        return Some(ClientHello {
            version,
            sni: None,
            ciphers,
            extensions: Vec::new(),
            alpn: Vec::new(),
            sig_algs: Vec::new(),
        });
    }
    let extensions_len = read_u16(body, cursor)? as usize;
    cursor += 2;
    if cursor + extensions_len > body.len() {
        return None;
    }
    let extensions_end = cursor + extensions_len;
    let mut extensions = Vec::new();
    let mut sni = None;
    let mut alpn = Vec::new();
    let mut sig_algs = Vec::new();
    while cursor + 4 <= extensions_end {
        let ext_type = read_u16(body, cursor)?;
        let ext_len = read_u16(body, cursor + 2)? as usize;
        cursor += 4;
        if cursor + ext_len > extensions_end {
            break;
        }
        let ext_data = &body[cursor..cursor + ext_len];
        if !is_grease(ext_type) {
            extensions.push(ext_type);
        }
        if ext_type == 0x0000 && ext_data.len() > 5 {
            let name_len = read_u16(ext_data, 3)? as usize;
            if 5 + name_len <= ext_data.len() {
                sni = Some(String::from_utf8_lossy(&ext_data[5..5 + name_len]).to_string());
            }
        }
        if ext_type == 0x0010 {
            let mut index = 2usize;
            while index < ext_data.len() {
                let item_len = ext_data[index] as usize;
                index += 1;
                if index + item_len > ext_data.len() {
                    break;
                }
                alpn.push(String::from_utf8_lossy(&ext_data[index..index + item_len]).to_string());
                index += item_len;
            }
        }
        if ext_type == 0x000d && ext_data.len() > 2 {
            let list_len = read_u16(ext_data, 0)? as usize;
            let mut index = 2usize;
            let limit = std::cmp::min(ext_data.len(), 2 + list_len);
            while index + 2 <= limit {
                let alg = read_u16(ext_data, index)?;
                if !is_grease(alg) {
                    sig_algs.push(alg);
                }
                index += 2;
            }
        }
        cursor += ext_len;
    }
    Some(ClientHello {
        version,
        sni,
        ciphers,
        extensions,
        alpn,
        sig_algs,
    })
}

pub fn ja4(hello: &ClientHello, has_ip: bool) -> String {
    let version = match hello.version {
        0x0304 => "13",
        0x0303 => "12",
        _ => "10",
    };
    let sni_flag = if hello.sni.is_some() { "d" } else { "i" };
    let ip_flag = if has_ip { "i" } else { "" };
    let alpn_flag = if hello.alpn.is_empty() {
        "00".to_string()
    } else {
        let mut alpn_sorted = hello.alpn.clone();
        alpn_sorted.sort();
        let name = alpn_sorted
            .first()
            .cloned()
            .unwrap_or_default()
            .replace('-', "")
            .to_lowercase();
        if name.is_empty() {
            "00".to_string()
        } else {
            name.chars().take(2).collect()
        }
    };

    let mut ciphers = hello.ciphers.clone();
    ciphers.sort_unstable();
    let cipher_list = ciphers
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<String>>()
        .join(",");

    let mut extension_values: Vec<u16> = hello
        .extensions
        .iter()
        .copied()
        .filter(|value| *value != 0x0000 && *value != 0x0010)
        .collect();
    extension_values.extend(hello.sig_algs.iter().copied());
    extension_values.sort_unstable();
    let extension_list = extension_values
        .iter()
        .map(|value| format!("{:04x}", value))
        .collect::<Vec<String>>()
        .join(",");

    let alpn_list = {
        let mut values = hello.alpn.clone();
        values.sort();
        values.join(",")
    };

    format!(
        "t{}{}{}{}{}_{}_{}_{}",
        version,
        sni_flag,
        ip_flag,
        ciphers.len().min(99),
        format!("{:02}{:02}", hello.extensions.len().min(99), alpn_flag),
        truncated_hash(cipher_list.as_bytes()),
        truncated_hash(extension_list.as_bytes()),
        truncated_hash(alpn_list.as_bytes())
    )
}
