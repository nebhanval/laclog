// LacLog v1.0.0
// Pure-Rust, zero-dependency lossless compressor and index-less search engine
// for system logs, NDJSON, CSV, and tabular telemetry.
//
// Components:
//   1. Streaming SHA-256 verification
//   2. Range coder, lc=3 optimal-DP LZMA, and Order-1/2 context mixer
//   3. Header factorization, OR-cluster schema induction, and MDL column codecs
//   4. Recursive tree-columnar NDJSON codec
//   5. Three-tier index-less compressed search (grep / count)

use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

const MAGIC: &[u8; 4] = b"LACL";
const VERSION: u8 = 11;
const BLK_MODE_LOG: u8 = 0;
const BLK_MODE_JSON: u8 = 1;
const BLK_MODE_RAW_LZ: u8 = 2;
const BLOCK_LINES: usize = 524_288;
const BLOCK_MAX_BYTES: usize = 48 * 1024 * 1024; // Cap per-block RAM at 48 MB for streaming multi-GB files
const MAX_LINE_LEN: usize = 16_384;
const MAX_TOKS: usize = 512;
const MAX_HDR_TOKS: usize = 20;
const MTF_REG_SIZE: usize = 64;

// Ablation feature switches (default: all ON; togglable via CLI for reproducible paper ablations)
static OPT_RAW_LZ: AtomicBool = AtomicBool::new(false);
static OPT_USE_HMS: AtomicBool = AtomicBool::new(true);
static OPT_USE_SUBSPLIT: AtomicBool = AtomicBool::new(true);
static OPT_USE_POOLS: AtomicBool = AtomicBool::new(true);
static OPT_USE_KEYED: AtomicBool = AtomicBool::new(true);
static OPT_FAST_LZ: AtomicBool = AtomicBool::new(false);

// ----------------------------------------------------------------------------
// 1. STREAMING BUILT-IN SHA-256 (zero CRATES — BOUNDED-RAM CRYPTOGRAPHIC VERIFY)
// ----------------------------------------------------------------------------
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}
impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    fn new() -> Self {
        Self {
            h: [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }
    #[inline]
    fn compress_block(h: &mut [u32; 8], chunk: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(Self::K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress_block(&mut self.h, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress_block(&mut self.h, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] { *b = 0; }
            let blk = self.buf;
            Self::compress_block(&mut self.h, &blk);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] { *b = 0; }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        Self::compress_block(&mut self.h, &blk);
        let mut s = String::with_capacity(64);
        for v in self.h { s.push_str(&format!("{:08X}", v)); }
        s
    }
}
#[allow(dead_code)]
fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

// ----------------------------------------------------------------------------
// 2. VARINT, ZIGZAG, & BYTE SEARCH HELPERS
// ----------------------------------------------------------------------------
#[inline(always)]
fn put_uvar(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline(always)]
fn get_uvar(src: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= src.len() { return Err("Truncated uvarint".into()); }
        let b = src[*pos];
        *pos += 1;
        v |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 { return Ok(v); }
        shift += 7;
        if shift >= 64 { return Err("Overflow uvarint".into()); }
    }
}

#[inline(always)]
fn zigzag_enc(d: i64) -> u64 { ((d << 1) ^ (d >> 63)) as u64 }
#[inline(always)]
fn zigzag_dec(z: u64) -> i64 { ((z >> 1) as i64) ^ (-((z & 1) as i64)) }

#[inline(always)]
fn put_u32(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline(always)]
fn get_u32(src: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > src.len() { return Err("Truncated u32".into()); }
    let v = u32::from_le_bytes([src[*pos], src[*pos+1], src[*pos+2], src[*pos+3]]);
    *pos += 4;
    Ok(v)
}

#[inline(always)]
fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() { return true; }
    if needle.len() > hay.len() { return false; }
    let first = needle[0];
    let last_idx = needle.len() - 1;
    let last = needle[last_idx];
    let end = hay.len() - needle.len() + 1;
    let mut i = 0;
    while i < end {
        if hay[i] == first && hay[i + last_idx] == last && &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

// ----------------------------------------------------------------------------
// 3. FAST 8-WAY PURE-RUST MINI-LZMA (LZ77 + REP0..3 + ORDER-1 RANGE CODER)
// ----------------------------------------------------------------------------
const PROB_BITS: u32 = 12;
const PROB_HALF: u16 = 1 << (PROB_BITS - 1); // 2048

struct RangeEnc { low: u32, high: u32, out: Vec<u8> }
impl RangeEnc {
    fn new(cap: usize) -> Self { Self { low: 0, high: 0xFFFF_FFFF, out: Vec::with_capacity(cap) } }
    #[inline(always)]
    fn enc_bit(&mut self, prob: &mut u16, bit: u32) {
        let p = *prob as u32;
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> PROB_BITS) as u32;
        if bit != 0 {
            self.high = mid;
            *prob = (*prob + ((4096 - *prob) >> 5)).min(4095);
        } else {
            self.low = mid.wrapping_add(1);
            *prob = (*prob - (*prob >> 5)).max(1);
        }
        while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
            self.out.push((self.low >> 24) as u8);
            self.low <<= 8;
            self.high = (self.high << 8) | 0xFF;
        }
    }
    #[inline(always)]
    fn enc_bit_fixed(&mut self, prob: u16, bit: u32) {
        let p = prob as u32;
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> PROB_BITS) as u32;
        if bit != 0 { self.high = mid; } else { self.low = mid.wrapping_add(1); }
        while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
            self.out.push((self.low >> 24) as u8);
            self.low <<= 8;
            self.high = (self.high << 8) | 0xFF;
        }
    }
    #[inline(always)]
    fn enc_direct(&mut self, val: u32, nbits: u32) {
        for i in (0..nbits).rev() {
            let bit = (val >> i) & 1;
            let mid = self.low + ((self.high - self.low) >> 1);
            if bit != 0 { self.high = mid; } else { self.low = mid.wrapping_add(1); }
            while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
                self.out.push((self.low >> 24) as u8);
                self.low <<= 8;
                self.high = (self.high << 8) | 0xFF;
            }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        for _ in 0..4 { self.out.push((self.low >> 24) as u8); self.low <<= 8; }
        self.out
    }
}

struct RangeDec<'a> { low: u32, high: u32, code: u32, src: &'a [u8], pos: usize }
impl<'a> RangeDec<'a> {
    fn new(src: &'a [u8]) -> Self {
        let mut d = Self { low: 0, high: 0xFFFF_FFFF, code: 0, src, pos: 0 };
        for _ in 0..4 { d.code = (d.code << 8) | (d.next_byte() as u32); }
        d
    }
    #[inline(always)]
    fn next_byte(&mut self) -> u8 {
        if self.pos < self.src.len() { let b = self.src[self.pos]; self.pos += 1; b } else { 0 }
    }
    #[inline(always)]
    fn dec_bit(&mut self, prob: &mut u16) -> u32 {
        let p = *prob as u32;
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> PROB_BITS) as u32;
        let bit = if self.code <= mid {
            self.high = mid;
            *prob = (*prob + ((4096 - *prob) >> 5)).min(4095);
            1
        } else {
            self.low = mid.wrapping_add(1);
            *prob = (*prob - (*prob >> 5)).max(1);
            0
        };
        while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
            self.low <<= 8;
            self.high = (self.high << 8) | 0xFF;
            self.code = (self.code << 8) | (self.next_byte() as u32);
        }
        bit
    }
    #[inline(always)]
    fn dec_bit_fixed(&mut self, prob: u16) -> u32 {
        let p = prob as u32;
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> PROB_BITS) as u32;
        let bit = if self.code <= mid { self.high = mid; 1 } else { self.low = mid.wrapping_add(1); 0 };
        while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
            self.low <<= 8;
            self.high = (self.high << 8) | 0xFF;
            self.code = (self.code << 8) | (self.next_byte() as u32);
        }
        bit
    }
    #[inline(always)]
    fn dec_direct(&mut self, nbits: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..nbits {
            let mid = self.low + ((self.high - self.low) >> 1);
            let bit = if self.code <= mid { self.high = mid; 1 } else { self.low = mid.wrapping_add(1); 0 };
            v = (v << 1) | bit;
            while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
                self.low <<= 8;
                self.high = (self.high << 8) | 0xFF;
                self.code = (self.code << 8) | (self.next_byte() as u32);
            }
        }
        v
    }
}

struct BitTree { probs: Vec<u16>, bits: u32 }
impl BitTree {
    fn new(bits: u32) -> Self { Self { probs: vec![PROB_HALF; 1 << bits], bits } }
    #[inline(always)]
    fn enc(&mut self, rc: &mut RangeEnc, sym: u32) {
        let mut m = 1usize;
        for i in (0..self.bits).rev() {
            let bit = (sym >> i) & 1;
            rc.enc_bit(&mut self.probs[m], bit);
            m = (m << 1) | (bit as usize);
        }
    }
    #[inline(always)]
    fn dec(&mut self, rc: &mut RangeDec) -> u32 {
        let mut m = 1usize;
        for _ in 0..self.bits {
            let bit = rc.dec_bit(&mut self.probs[m]);
            m = (m << 1) | (bit as usize);
        }
        (m - (1 << self.bits)) as u32
    }
}

struct LenCoder {
    choice0: u16, choice1: u16,
    low: [BitTree; 4], mid: [BitTree; 4], high: BitTree,
}
impl LenCoder {
    fn new() -> Self {
        Self {
            choice0: PROB_HALF, choice1: PROB_HALF,
            low: std::array::from_fn(|_| BitTree::new(3)),
            mid: std::array::from_fn(|_| BitTree::new(4)),
            high: BitTree::new(8),
        }
    }
    #[inline(always)]
    fn enc(&mut self, rc: &mut RangeEnc, len: usize, pos_st: usize) {
        let l = (len - 2) as u32;
        if l < 8 {
            rc.enc_bit(&mut self.choice0, 0);
            self.low[pos_st].enc(rc, l);
        } else if l < 24 {
            rc.enc_bit(&mut self.choice0, 1);
            rc.enc_bit(&mut self.choice1, 0);
            self.mid[pos_st].enc(rc, l - 8);
        } else {
            rc.enc_bit(&mut self.choice0, 1);
            rc.enc_bit(&mut self.choice1, 1);
            self.high.enc(rc, (l - 24).min(255));
        }
    }
    #[inline(always)]
    fn dec(&mut self, rc: &mut RangeDec, pos_st: usize) -> usize {
        if rc.dec_bit(&mut self.choice0) == 0 { 2 + self.low[pos_st].dec(rc) as usize }
        else if rc.dec_bit(&mut self.choice1) == 0 { 10 + self.mid[pos_st].dec(rc) as usize }
        else { 26 + self.high.dec(rc) as usize }
    }
}

#[inline(always)]
fn enc_rev_bits(probs: &mut [u16], rc: &mut RangeEnc, mut sym: u32, nbits: u32) {
    let mut m = 1usize;
    for _ in 0..nbits {
        let bit = sym & 1;
        rc.enc_bit(&mut probs[m], bit);
        m = (m << 1) | (bit as usize);
        sym >>= 1;
    }
}

#[inline(always)]
fn dec_rev_bits(probs: &mut [u16], rc: &mut RangeDec, nbits: u32) -> u32 {
    let mut m = 1usize;
    let mut sym = 0u32;
    for i in 0..nbits {
        let bit = rc.dec_bit(&mut probs[m]);
        m = (m << 1) | (bit as usize);
        sym |= bit << i;
    }
    sym
}

struct LzState {
    is_match: [u16; 64], is_rep: [u16; 16],
    is_rep0: [u16; 16], is_rep0_long: [u16; 64],
    is_rep1: [u16; 16], is_rep2: [u16; 16],
    lit: [[u16; 768]; 8], // LZMA lc=3 (8 rows = 12 KB, L1-cache resident + 32x faster adaptation)
    len_match: LenCoder, len_rep: LenCoder,
    dist_slot: [BitTree; 4],
    pos_decoders: [u16; 115], // LZMA adaptive reverse bit-tree for dist slots 4..13 (dist 5..128)
    dist_align: [u16; 16],    // LZMA reverse bit-tree for bottom 4 distance bits
}

#[inline(always)]
fn build_prob_prices() -> [u32; 256] {
    let mut t = [0u32; 256];
    for i in 0..256 {
        let p = ((i * 16 + 8) as f64) / 4096.0;
        t[i] = ((-p.log2()) * 64.0).round() as u32;
    }
    t
}

#[inline(always)]
fn price_bit(prices: &[u32; 256], prob: u16, bit: u32) -> u32 {
    // In RangeEnc: bit==1 has prob p/4096, bit==0 has prob (4096-p)/4096
    let p = if bit != 0 { prob as usize } else { (4096 - prob) as usize };
    prices[(p >> 4).min(255)]
}

#[inline(always)]
fn price_bittree(prices: &[u32; 256], bt: &BitTree, sym: u32) -> u32 {
    let mut pr = 0u32;
    let mut m = 1usize;
    for i in (0..bt.bits).rev() {
        let bit = (sym >> i) & 1;
        pr += price_bit(prices, bt.probs[m], bit);
        m = (m << 1) | (bit as usize);
    }
    pr
}

#[inline(always)]
fn price_rev_bits(prices: &[u32; 256], probs: &[u16], mut sym: u32, nbits: u32) -> u32 {
    let mut pr = 0u32;
    let mut m = 1usize;
    for _ in 0..nbits {
        let bit = sym & 1;
        pr += price_bit(prices, probs[m], bit);
        m = (m << 1) | (bit as usize);
        sym >>= 1;
    }
    pr
}

impl LzState {
    fn new() -> Self {
        Self {
            is_match: [PROB_HALF; 64], is_rep: [PROB_HALF; 16],
            is_rep0: [PROB_HALF; 16], is_rep0_long: [PROB_HALF; 64],
            is_rep1: [PROB_HALF; 16], is_rep2: [PROB_HALF; 16],
            lit: [[PROB_HALF; 768]; 8],
            len_match: LenCoder::new(), len_rep: LenCoder::new(),
            dist_slot: std::array::from_fn(|_| BitTree::new(6)),
            pos_decoders: [PROB_HALF; 115],
            dist_align: [PROB_HALF; 16],
        }
    }
    #[inline(always)]
    fn enc_lit(&mut self, rc: &mut RangeEnc, prev: u8, byte: u8) {
        let row = &mut self.lit[(prev >> 5) as usize];
        let mut m = 1usize;
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as u32;
            rc.enc_bit(&mut row[m], bit);
            m = (m << 1) | (bit as usize);
        }
    }
    #[inline(always)]
    fn enc_lit_matched(&mut self, rc: &mut RangeEnc, prev: u8, mut match_b: u8, byte: u8) {
        let row = &mut self.lit[(prev >> 5) as usize];
        let mut m = 1usize;
        let mut offs = 256usize;
        for i in (0..8).rev() {
            let mbit = ((match_b >> 7) & 1) as usize;
            match_b <<= 1;
            let bit = ((byte >> i) & 1) as u32;
            let idx = if offs != 0 { (1 + mbit) * 256 + m } else { m };
            rc.enc_bit(&mut row[idx], bit);
            m = (m << 1) | (bit as usize);
            if mbit != (bit as usize) { offs = 0; }
        }
    }
    #[inline(always)]
    fn price_lit(&self, prices: &[u32; 256], prev: u8, byte: u8) -> u32 {
        let row = &self.lit[(prev >> 5) as usize];
        let mut pr = 0u32;
        let mut m = 1usize;
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as u32;
            pr += price_bit(prices, row[m], bit);
            m = (m << 1) | (bit as usize);
        }
        pr
    }
    #[inline(always)]
    fn price_lit_matched(&self, prices: &[u32; 256], prev: u8, mut match_b: u8, byte: u8) -> u32 {
        let row = &self.lit[(prev >> 5) as usize];
        let mut pr = 0u32;
        let mut m = 1usize;
        let mut offs = 256usize;
        for i in (0..8).rev() {
            let mbit = ((match_b >> 7) & 1) as usize;
            match_b <<= 1;
            let bit = ((byte >> i) & 1) as u32;
            let idx = if offs != 0 { (1 + mbit) * 256 + m } else { m };
            pr += price_bit(prices, row[idx], bit);
            m = (m << 1) | (bit as usize);
            if mbit != (bit as usize) { offs = 0; }
        }
        pr
    }
    #[inline(always)]
    fn price_len(prices: &[u32; 256], lc: &LenCoder, len: usize, pos_st: usize) -> u32 {
        let l = (len - 2) as u32;
        if l < 8 {
            price_bit(prices, lc.choice0, 0) + price_bittree(prices, &lc.low[pos_st], l)
        } else if l < 24 {
            price_bit(prices, lc.choice0, 1)
                + price_bit(prices, lc.choice1, 0)
                + price_bittree(prices, &lc.mid[pos_st], l - 8)
        } else {
            price_bit(prices, lc.choice0, 1)
                + price_bit(prices, lc.choice1, 1)
                + price_bittree(prices, &lc.high, (l - 24).min(255))
        }
    }
    #[inline(always)]
    fn price_dist(&self, prices: &[u32; 256], dist: usize, len: usize) -> u32 {
        let d = (dist - 1) as u32;
        let len_cls = (len - 2).min(3);
        if d < 4 {
            price_bittree(prices, &self.dist_slot[len_cls], d)
        } else {
            let hi_bit = 31 - d.leading_zeros();
            let slot = (hi_bit << 1) + ((d >> (hi_bit - 1)) & 1);
            let mut pr = price_bittree(prices, &self.dist_slot[len_cls], slot);
            let extra = hi_bit - 1;
            let base = (2 | (slot & 1)) << extra;
            let rem = d - base;
            if slot < 14 {
                pr += price_rev_bits(prices, &self.pos_decoders[(base - slot) as usize..], rem, extra);
            } else {
                pr += (extra - 4) * 64 + price_rev_bits(prices, &self.dist_align, rem & 15, 4);
            }
            pr
        }
    }
    #[inline(always)]
    fn dec_lit(&mut self, rc: &mut RangeDec, prev: u8) -> u8 {
        let row = &mut self.lit[(prev >> 5) as usize];
        let mut m = 1usize;
        for _ in 0..8 {
            let bit = rc.dec_bit(&mut row[m]);
            m = (m << 1) | (bit as usize);
        }
        (m - 256) as u8
    }
    #[inline(always)]
    fn dec_lit_matched(&mut self, rc: &mut RangeDec, prev: u8, mut match_b: u8) -> u8 {
        let row = &mut self.lit[(prev >> 5) as usize];
        let mut m = 1usize;
        let mut offs = 256usize;
        for _ in 0..8 {
            let mbit = ((match_b >> 7) & 1) as usize;
            match_b <<= 1;
            let idx = if offs != 0 { (1 + mbit) * 256 + m } else { m };
            let bit = rc.dec_bit(&mut row[idx]);
            m = (m << 1) | (bit as usize);
            if mbit != (bit as usize) { offs = 0; }
        }
        (m - 256) as u8
    }
    #[inline(always)]
    fn enc_dist(&mut self, rc: &mut RangeEnc, dist: usize, len: usize) {
        let d = (dist - 1) as u32;
        let len_cls = (len - 2).min(3);
        if d < 4 {
            self.dist_slot[len_cls].enc(rc, d);
        } else {
            let hi_bit = 31 - d.leading_zeros();
            let slot = (hi_bit << 1) + ((d >> (hi_bit - 1)) & 1);
            self.dist_slot[len_cls].enc(rc, slot);
            let extra = hi_bit - 1;
            let base = (2 | (slot & 1)) << extra;
            let rem = d - base;
            if slot < 14 {
                enc_rev_bits(&mut self.pos_decoders[(base - slot) as usize..], rc, rem, extra);
            } else {
                rc.enc_direct(rem >> 4, extra - 4);
                enc_rev_bits(&mut self.dist_align, rc, rem & 15, 4);
            }
        }
    }
    #[inline(always)]
    fn dec_dist(&mut self, rc: &mut RangeDec, len: usize) -> usize {
        let len_cls = (len - 2).min(3);
        let slot = self.dist_slot[len_cls].dec(rc);
        if slot < 4 { (slot + 1) as usize }
        else {
            let extra = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << extra;
            let low = if slot < 14 {
                dec_rev_bits(&mut self.pos_decoders[(base - slot) as usize..], rc, extra)
            } else {
                (rc.dec_direct(extra - 4) << 4) | dec_rev_bits(&mut self.dist_align, rc, 4)
            };
            (base + low + 1) as usize
        }
    }
}

const LZ_MAX_LEN: usize = 273;
const LZ_WIN: usize = 1 << 24; // 16 MB sliding window
const LZ_HASH_BITS: usize = 18; // 262K buckets for HC4 hash chain
const LZ_HASH_MASK: usize = (1 << LZ_HASH_BITS) - 1;
const LZ_OPT_LEN: usize = 512;
const LZ_NICE_LEN: usize = 64;
const LZ_CHAIN_LIMIT: usize = 64;

#[inline(always)]
fn hash2(data: &[u8], i: usize) -> usize {
    (data[i] as usize) | ((data[i + 1] as usize) << 8)
}

#[inline(always)]
fn hash3(data: &[u8], i: usize) -> usize {
    let v = (data[i] as u32) | ((data[i+1] as u32) << 8) | ((data[i+2] as u32) << 16);
    ((v.wrapping_mul(0x9E37_79B1)) >> (32 - 15)) as usize & ((1 << 15) - 1)
}

#[inline(always)]
fn hash4(data: &[u8], i: usize) -> usize {
    let v = u32::from_le_bytes([data[i], data[i+1], data[i+2], data[i+3]]);
    ((v.wrapping_mul(0x9E37_79B1)) >> (32 - LZ_HASH_BITS)) as usize & LZ_HASH_MASK
}

#[inline(always)]
fn match_len_at(data: &[u8], a: usize, b: usize, max_l: usize) -> usize {
    let mut l = 0usize;
    while l + 8 <= max_l {
        let va = u64::from_le_bytes([data[a+l],data[a+l+1],data[a+l+2],data[a+l+3],data[a+l+4],data[a+l+5],data[a+l+6],data[a+l+7]]);
        let vb = u64::from_le_bytes([data[b+l],data[b+l+1],data[b+l+2],data[b+l+3],data[b+l+4],data[b+l+5],data[b+l+6],data[b+l+7]]);
        if va != vb { return l + ((va ^ vb).trailing_zeros() >> 3) as usize; }
        l += 8;
    }
    while l < max_l && data[a + l] == data[b + l] { l += 1; }
    l
}

fn looks_random_hex(data: &[u8]) -> bool {
    if data.len() < 1024 { return false; }
    let mut seen = [0u16; 256];
    let sample = data.len().min(4096);
    for &b in &data[..sample] { seen[b as usize] += 1; }
    let distinct = seen.iter().filter(|&&c| c > 0).count();
    let max_c = *seen.iter().max().unwrap_or(&0) as usize;
    distinct >= 245 && max_c < (sample / 40)
}

#[inline(always)]
fn lz_next_state_lit(s: u8) -> u8 {
    if s < 4 { 0 } else if s < 10 { s - 3 } else { s - 6 }
}
#[inline(always)]
fn lz_next_state_match(s: u8) -> u8 { if s < 7 { 7 } else { 10 } }
#[inline(always)]
fn lz_next_state_rep(s: u8) -> u8 { if s < 7 { 8 } else { 11 } }
#[inline(always)]
fn lz_next_state_short_rep(s: u8) -> u8 { if s < 7 { 9 } else { 11 } }

struct MatchFinder {
    head2: Vec<u32>,
    head3: Vec<u32>,
    head4: Vec<u32>,
    prev4: Vec<u32>,
    win_mask: usize,
    inserted_up_to: usize,
}
impl MatchFinder {
    fn new(n: usize) -> Self {
        let win_sz = n.next_power_of_two().clamp(1024, LZ_WIN);
        Self {
            head2: vec![0u32; 65536],
            head3: vec![0u32; 1 << 15],
            head4: vec![0u32; 1 << LZ_HASH_BITS],
            prev4: vec![0u32; win_sz],
            win_mask: win_sz - 1,
            inserted_up_to: 0,
        }
    }
    #[inline(always)]
    fn insert_one(&mut self, data: &[u8], i: usize) {
        let n = data.len();
        if i + 2 <= n {
            self.head2[hash2(data, i)] = (i + 1) as u32;
        }
        if i + 3 <= n {
            self.head3[hash3(data, i)] = (i + 1) as u32;
        }
        if i + 4 <= n {
            let h4 = hash4(data, i);
            self.prev4[i & self.win_mask] = self.head4[h4];
            self.head4[h4] = (i + 1) as u32;
        }
    }
    #[inline(always)]
    fn advance_to(&mut self, data: &[u8], target: usize) {
        while self.inserted_up_to < target {
            let p = self.inserted_up_to;
            self.insert_one(data, p);
            self.inserted_up_to = p + 1;
        }
    }
    #[inline]
    fn find_and_insert(&mut self, data: &[u8], i: usize, out: &mut Vec<(usize, usize)>) {
        out.clear();
        self.advance_to(data, i);
        let n = data.len();
        let max_l = (n - i).min(LZ_MAX_LEN);
        let mut best_len = 1usize;

        // 2-byte close match (strictly len=2 so head4 is never shadowed by faraway matches)
        if max_l >= 2 {
            let c2 = self.head2[hash2(data, i)];
            if c2 != 0 {
                let cand = (c2 - 1) as usize;
                let dist = i - cand;
                if dist > 0 && dist <= 2048 && data[cand] == data[i] && data[cand + 1] == data[i + 1] {
                    out.push((2, dist));
                    best_len = 2;
                }
            }
        }
        // 3-byte medium-distance match (strictly len=3 so head4 finds nearest >=4 matches)
        if max_l >= 3 {
            let c3 = self.head3[hash3(data, i)];
            if c3 != 0 {
                let cand = (c3 - 1) as usize;
                let dist = i - cand;
                if dist > 0 && dist <= 16384
                    && data[cand] == data[i] && data[cand + 1] == data[i + 1] && data[cand + 2] == data[i + 2]
                {
                    out.push((3, dist));
                    best_len = 3;
                }
            }
        }
        // 4+ byte deep HC4 hash chain (visited strictly nearest-first)
        if max_l >= 4 {
            let h4 = hash4(data, i);
            let mut cur = self.head4[h4];
            let mut steps = 0usize;
            let min_pos = i.saturating_sub(LZ_WIN);
            let mut best4 = 3usize;
            while cur != 0 && steps < LZ_CHAIN_LIMIT {
                let cand = (cur - 1) as usize;
                if cand < min_pos || cand >= i { break; }
                let dist = i - cand;
                if best4 < max_l && data[cand + best4] == data[i + best4]
                    && data[cand] == data[i] && data[cand + 1] == data[i + 1]
                {
                    let l = match_len_at(data, cand, i, max_l);
                    if l > best4 {
                        out.push((l, dist));
                        best4 = l;
                        if best4 >= LZ_NICE_LEN || best4 == max_l { break; }
                    }
                }
                let next = self.prev4[cand & self.win_mask];
                if next >= cur { break; }
                cur = next;
                steps += 1;
            }
            let _ = best_len;
        }
        self.insert_one(data, i);
        self.inserted_up_to = i + 1;
    }
}

#[derive(Clone, Copy)]
struct OptNode {
    price: u32,
    state: u8,
    reps: [u32; 4],
    pos_prev: u16,
    back_prev: u32,
    prev1_is_char: bool,
    prev2: bool,
    pos_prev2: u16,
    back_prev2: u32,
}
impl OptNode {
    const INF: u32 = u32::MAX / 2;
    fn blank() -> Self {
        Self {
            price: Self::INF, state: 0, reps: [1; 4],
            pos_prev: 0, back_prev: u32::MAX,
            prev1_is_char: false, prev2: false, pos_prev2: 0, back_prev2: 0,
        }
    }
}

fn lz_emit_token(
    data: &[u8],
    i: usize,
    len: usize,
    back: u32,
    st: &mut LzState,
    rc: &mut RangeEnc,
    state: &mut usize,
    reps: &mut [usize; 4],
) {
    let pos_st = i & 3;
    let m_ctx = ((*state & 15) << 2) | pos_st;
    if back == u32::MAX {
        rc.enc_bit(&mut st.is_match[m_ctx], 0);
        let prev = if i > 0 { data[i - 1] } else { 0 };
        if *state >= 7 && reps[0] <= i {
            st.enc_lit_matched(rc, prev, data[i - reps[0]], data[i]);
        } else {
            st.enc_lit(rc, prev, data[i]);
        }
        *state = lz_next_state_lit(*state as u8) as usize;
    } else if back == 0 && len == 1 {
        rc.enc_bit(&mut st.is_match[m_ctx], 1);
        rc.enc_bit(&mut st.is_rep[*state], 1);
        rc.enc_bit(&mut st.is_rep0[*state], 0);
        rc.enc_bit(&mut st.is_rep0_long[m_ctx], 0);
        *state = lz_next_state_short_rep(*state as u8) as usize;
    } else if back < 4 {
        let r = back as usize;
        rc.enc_bit(&mut st.is_match[m_ctx], 1);
        rc.enc_bit(&mut st.is_rep[*state], 1);
        if r == 0 {
            rc.enc_bit(&mut st.is_rep0[*state], 0);
            rc.enc_bit(&mut st.is_rep0_long[m_ctx], 1);
        } else {
            rc.enc_bit(&mut st.is_rep0[*state], 1);
            if r == 1 {
                rc.enc_bit(&mut st.is_rep1[*state], 0);
                let d = reps[1]; reps[1] = reps[0]; reps[0] = d;
            } else {
                rc.enc_bit(&mut st.is_rep1[*state], 1);
                if r == 2 {
                    rc.enc_bit(&mut st.is_rep2[*state], 0);
                    let d = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = d;
                } else {
                    rc.enc_bit(&mut st.is_rep2[*state], 1);
                    let d = reps[3]; reps[3] = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = d;
                }
            }
        }
        st.len_rep.enc(rc, len, pos_st);
        *state = lz_next_state_rep(*state as u8) as usize;
    } else {
        let dist = (back - 3) as usize;
        rc.enc_bit(&mut st.is_match[m_ctx], 1);
        rc.enc_bit(&mut st.is_rep[*state], 0);
        st.len_match.enc(rc, len, pos_st);
        st.enc_dist(rc, dist, len);
        reps[3] = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = dist;
        *state = lz_next_state_match(*state as u8) as usize;
    }
}

#[inline(always)]
fn cm_upd(p: &mut u16, bit: u32) {
    if bit != 0 { *p = (*p + ((4096 - *p) >> 4)).min(4095); }
    else { *p = (*p - (*p >> 4)).max(1); }
}

fn cm_compress(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut rc = RangeEnc::new(n / 2 + 64);
    let mut o1 = vec![[PROB_HALF; 256]; 256];
    let mut o2 = vec![[PROB_HALF; 256]; 2048];
    let mut oskip = vec![[PROB_HALF; 256]; 256];
    let mut p1 = 0usize;
    let mut p2 = 0usize;
    for &byte in data {
        let h2 = ((p2.wrapping_mul(257)) ^ p1) & 2047;
        let r1 = &mut o1[p1];
        let r2 = &mut o2[h2];
        let rs = &mut oskip[p2];
        let mut m = 1usize;
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as u32;
            let pmix = (((r1[m] as u32) * 3 + (r2[m] as u32) * 4 + (rs[m] as u32)) >> 3).clamp(1, 4095) as u16;
            rc.enc_bit_fixed(pmix, bit);
            cm_upd(&mut r1[m], bit);
            cm_upd(&mut r2[m], bit);
            cm_upd(&mut rs[m], bit);
            m = (m << 1) | (bit as usize);
        }
        p2 = p1;
        p1 = byte as usize;
    }
    rc.finish()
}

fn cm_decompress(comp: &[u8], orig_len: usize) -> Vec<u8> {
    let mut rc = RangeDec::new(comp);
    let mut o1 = vec![[PROB_HALF; 256]; 256];
    let mut o2 = vec![[PROB_HALF; 256]; 2048];
    let mut oskip = vec![[PROB_HALF; 256]; 256];
    let mut out = Vec::with_capacity(orig_len);
    let mut p1 = 0usize;
    let mut p2 = 0usize;
    for _ in 0..orig_len {
        let h2 = ((p2.wrapping_mul(257)) ^ p1) & 2047;
        let r1 = &mut o1[p1];
        let r2 = &mut o2[h2];
        let rs = &mut oskip[p2];
        let mut m = 1usize;
        for _ in 0..8 {
            let pmix = (((r1[m] as u32) * 3 + (r2[m] as u32) * 4 + (rs[m] as u32)) >> 3).clamp(1, 4095) as u16;
            let bit = rc.dec_bit_fixed(pmix);
            cm_upd(&mut r1[m], bit);
            cm_upd(&mut r2[m], bit);
            cm_upd(&mut rs[m], bit);
            m = (m << 1) | (bit as usize);
        }
        let b = (m - 256) as u8;
        out.push(b);
        p2 = p1;
        p1 = b as usize;
    }
    out
}

fn lz_compress_fast(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut rc = RangeEnc::new(n / 2 + 64);
    let mut st = LzState::new();
    let mut ht = vec![[0u32; 8]; 1 << 17];
    let mut ht3 = vec![[0u32; 2]; 1 << 15];
    let hmask = (1 << 17) - 1;
    let mut reps = [1usize; 4];
    let mut state = 0usize;
    let mut i = 0usize;
    while i < n {
        let max_l = (n - i).min(LZ_MAX_LEN);
        let mut best_rep_idx = None;
        let mut best_rep_len = 0usize;
        for r in 0..4 {
            let d = reps[r];
            if d <= i && d <= LZ_WIN {
                let l = match_len_at(data, i - d, i, max_l);
                if l >= 2 && l > best_rep_len { best_rep_len = l; best_rep_idx = Some(r); }
            }
        }
        let short_rep0 = reps[0] <= i && data[i - reps[0]] == data[i];
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if best_rep_len < 64 && i + 4 <= n {
            let h = hash4(data, i) & hmask;
            for &c in &ht[h] {
                if c == 0 { continue; }
                let cand = (c - 1) as usize;
                let dist = i - cand;
                if dist == 0 || dist > LZ_WIN { continue; }
                if best_len >= 3 && i + best_len < n && data[cand + best_len] != data[i + best_len] { continue; }
                let l = match_len_at(data, cand, i, max_l);
                if l >= 4 && (l > best_len || (l == best_len && dist < best_dist)) {
                    best_len = l; best_dist = dist;
                    if l >= 96 { break; }
                }
            }
            if best_len < 4 {
                let h3 = hash3(data, i);
                for &c in &ht3[h3] {
                    if c == 0 { continue; }
                    let cand = (c - 1) as usize;
                    let dist = i - cand;
                    if dist > 0 && dist <= 8192 && data[cand] == data[i] && data[cand + 1] == data[i + 1] && data[cand + 2] == data[i + 2] {
                        if best_len < 3 || dist < best_dist { best_len = 3; best_dist = dist; }
                    }
                }
            }
        }
        if i + 4 <= n {
            let h = hash4(data, i) & hmask;
            let b = &mut ht[h]; b.copy_within(0..7, 1); b[0] = (i + 1) as u32;
            let h3 = hash3(data, i);
            let b3 = &mut ht3[h3]; b3[1] = b3[0]; b3[0] = (i + 1) as u32;
        }
        let use_rep = best_rep_len >= 2 && (best_rep_len + 1 >= best_len || (best_rep_len + 2 >= best_len && best_dist >= 4096));
        let use_norm = !use_rep && (best_len >= 5 || (best_len == 4 && best_dist < 131_072) || (best_len == 3 && best_dist < 2048));
        if use_rep {
            let r = best_rep_idx.unwrap();
            lz_emit_token(data, i, best_rep_len, r as u32, &mut st, &mut rc, &mut state, &mut reps);
            let end = i + best_rep_len;
            let mut k = i + 1;
            while k < end && k + 4 <= n {
                let h = hash4(data, k) & hmask;
                let b = &mut ht[h]; b.copy_within(0..7, 1); b[0] = (k + 1) as u32;
                k += 1;
            }
            i = end;
        } else if use_norm {
            lz_emit_token(data, i, best_len, (best_dist + 3) as u32, &mut st, &mut rc, &mut state, &mut reps);
            let end = i + best_len;
            let mut k = i + 1;
            while k < end && k + 4 <= n {
                let h = hash4(data, k) & hmask;
                let b = &mut ht[h]; b.copy_within(0..7, 1); b[0] = (k + 1) as u32;
                k += 1;
            }
            i = end;
        } else if short_rep0 {
            lz_emit_token(data, i, 1, 0, &mut st, &mut rc, &mut state, &mut reps);
            i += 1;
        } else {
            lz_emit_token(data, i, 1, u32::MAX, &mut st, &mut rc, &mut state, &mut reps);
            i += 1;
        }
    }
    let body = rc.finish();
    if body.len() + 1 >= n {
        let mut out = Vec::with_capacity(n + 1); out.push(0); out.extend_from_slice(data); out
    } else {
        let mut out = Vec::with_capacity(body.len() + 1); out.push(1); out.extend_from_slice(&body); out
    }
}

fn lz_compress(data: &[u8], fast_skip_random: bool) -> Vec<u8> {
    if data.is_empty() { return Vec::new(); }
    let n = data.len();
    if n < 32 || (fast_skip_random && looks_random_hex(data)) {
        let mut out = Vec::with_capacity(n + 1);
        out.push(0);
        out.extend_from_slice(data);
        return out;
    }
    if OPT_FAST_LZ.load(Ordering::Relaxed) {
        return lz_compress_fast(data);
    }
    let prices = build_prob_prices();
    let mut rc = RangeEnc::new(n / 2 + 64);
    let mut st = LzState::new();
    let mut mf = MatchFinder::new(n);
    let mut reps = [1usize; 4];
    let mut state = 0usize;
    let mut i = 0usize;

    let mut opt = vec![OptNode::blank(); LZ_OPT_LEN + LZ_MAX_LEN + 8];
    let mut matches: Vec<(usize, usize)> = Vec::with_capacity(64);
    let mut plan: Vec<(usize, u32)> = Vec::with_capacity(LZ_OPT_LEN + 8);

    while i < n {
        let max_l = (n - i).min(LZ_MAX_LEN);
        mf.find_and_insert(data, i, &mut matches);

        let mut rep_lens = [0usize; 4];
        let mut best_rep_idx = 0usize;
        let mut best_rep_len = 0usize;
        for r in 0..4 {
            let d = reps[r];
            if d <= i && d <= LZ_WIN {
                let l = match_len_at(data, i - d, i, max_l);
                rep_lens[r] = l;
                if l > best_rep_len { best_rep_len = l; best_rep_idx = r; }
            }
        }
        let max_mlen = matches.last().map(|&(l, _)| l).unwrap_or(0);

        if best_rep_len >= LZ_NICE_LEN && best_rep_len >= max_mlen {
            lz_emit_token(data, i, best_rep_len, best_rep_idx as u32, &mut st, &mut rc, &mut state, &mut reps);
            i += best_rep_len;
            continue;
        }
        if max_mlen >= LZ_NICE_LEN {
            let (ml, md) = *matches.last().unwrap();
            lz_emit_token(data, i, ml, (md + 3) as u32, &mut st, &mut rc, &mut state, &mut reps);
            i += ml;
            continue;
        }

        if best_rep_len < 2 && max_mlen < 2 {
            let pos_st = i & 3;
            let m_ctx = ((state & 15) << 2) | pos_st;
            let prev = if i > 0 { data[i - 1] } else { 0 };
            let match_b = if reps[0] <= i { data[i - reps[0]] } else { 0 };
            let lit_pr = price_bit(&prices, st.is_match[m_ctx], 0)
                + if state >= 7 && reps[0] <= i {
                    st.price_lit_matched(&prices, prev, match_b, data[i])
                } else {
                    st.price_lit(&prices, prev, data[i])
                };
            let srep_pr = if reps[0] <= i && data[i] == match_b {
                price_bit(&prices, st.is_match[m_ctx], 1)
                    + price_bit(&prices, st.is_rep[state], 1)
                    + price_bit(&prices, st.is_rep0[state], 0)
                    + price_bit(&prices, st.is_rep0_long[m_ctx], 0)
            } else {
                OptNode::INF
            };
            if srep_pr < lit_pr {
                lz_emit_token(data, i, 1, 0, &mut st, &mut rc, &mut state, &mut reps);
            } else {
                lz_emit_token(data, i, 1, u32::MAX, &mut st, &mut rc, &mut state, &mut reps);
            }
            i += 1;
            continue;
        }

        let mut len_end = best_rep_len.max(max_mlen).max(1);
        for k in 1..=len_end { opt[k].price = OptNode::INF; }
        opt[0].price = 0;
        opt[0].state = state as u8;
        opt[0].reps = [reps[0] as u32, reps[1] as u32, reps[2] as u32, reps[3] as u32];
        opt[0].prev1_is_char = false;
        opt[0].prev2 = false;

        {
            let pos_st = i & 3;
            let m_ctx = ((state & 15) << 2) | pos_st;
            let prev = if i > 0 { data[i - 1] } else { 0 };
            let match_b = if reps[0] <= i { data[i - reps[0]] } else { 0 };
            let p_match0 = price_bit(&prices, st.is_match[m_ctx], 0);
            let p_match1 = price_bit(&prices, st.is_match[m_ctx], 1);
            let p_rep0_hdr = p_match1 + price_bit(&prices, st.is_rep[state], 1);
            let p_norm_hdr = p_match1 + price_bit(&prices, st.is_rep[state], 0);

            let lit_pr = p_match0 + if state >= 7 && reps[0] <= i {
                st.price_lit_matched(&prices, prev, match_b, data[i])
            } else {
                st.price_lit(&prices, prev, data[i])
            };
            opt[1].price = lit_pr;
            opt[1].pos_prev = 0;
            opt[1].back_prev = u32::MAX;
            opt[1].prev1_is_char = false;
            opt[1].prev2 = false;

            if reps[0] <= i && data[i] == match_b {
                let srep_pr = p_rep0_hdr
                    + price_bit(&prices, st.is_rep0[state], 0)
                    + price_bit(&prices, st.is_rep0_long[m_ctx], 0);
                if srep_pr < opt[1].price {
                    opt[1].price = srep_pr;
                    opt[1].pos_prev = 0;
                    opt[1].back_prev = 0;
                    opt[1].prev1_is_char = false;
                    opt[1].prev2 = false;
                }
            }

            let p_r0 = p_rep0_hdr + price_bit(&prices, st.is_rep0[state], 0) + price_bit(&prices, st.is_rep0_long[m_ctx], 1);
            let p_r123 = p_rep0_hdr + price_bit(&prices, st.is_rep0[state], 1);
            let p_r1 = p_r123 + price_bit(&prices, st.is_rep1[state], 0);
            let p_r23 = p_r123 + price_bit(&prices, st.is_rep1[state], 1);
            let p_r2 = p_r23 + price_bit(&prices, st.is_rep2[state], 0);
            let p_r3 = p_r23 + price_bit(&prices, st.is_rep2[state], 1);
            let rep_hdrs = [p_r0, p_r1, p_r2, p_r3];

            for r in 0..4 {
                let rlen = rep_lens[r];
                if rlen < 2 { continue; }
                for l in 2..=rlen {
                    let pr = rep_hdrs[r] + LzState::price_len(&prices, &st.len_rep, l, pos_st);
                    if pr < opt[l].price {
                        opt[l].price = pr;
                        opt[l].pos_prev = 0;
                        opt[l].back_prev = r as u32;
                        opt[l].prev1_is_char = false;
                        opt[l].prev2 = false;
                    }
                }
            }

            let mut l_start = 2usize;
            for &(ml, md) in &matches {
                if ml < l_start { continue; }
                for l in l_start..=ml {
                    let pr = p_norm_hdr
                        + LzState::price_len(&prices, &st.len_match, l, pos_st)
                        + st.price_dist(&prices, md, l);
                    if pr < opt[l].price {
                        opt[l].price = pr;
                        opt[l].pos_prev = 0;
                        opt[l].back_prev = (md + 3) as u32;
                        opt[l].prev1_is_char = false;
                        opt[l].prev2 = false;
                    }
                }
                l_start = ml + 1;
            }
        }

        let mut cur = 0usize;
        let final_len = loop {
            cur += 1;
            if cur >= len_end || cur >= LZ_OPT_LEN || i + cur >= n { break cur; }
            let p = i + cur;
            let max_l_cur = (n - p).min(LZ_MAX_LEN);
            mf.find_and_insert(data, p, &mut matches);
            let c_max_mlen = matches.last().map(|&(l, _)| l).unwrap_or(0);
            if c_max_mlen >= LZ_NICE_LEN {
                break cur;
            }

            let (c_state, c_reps) = {
                let node = opt[cur];
                let pp = node.pos_prev as usize;
                let (mut s, mut r) = if node.prev1_is_char {
                    let prev_idx = pp - 1;
                    let (ps, pr) = if node.prev2 {
                        let p2 = node.pos_prev2 as usize;
                        let mut s2 = opt[p2].state;
                        let mut r2 = opt[p2].reps;
                        let b2 = node.back_prev2;
                        if b2 < 4 {
                            let idx = b2 as usize;
                            let d = r2[idx];
                            for j in (1..=idx).rev() { r2[j] = r2[j - 1]; }
                            r2[0] = d;
                            s2 = lz_next_state_rep(s2);
                        } else {
                            let d = b2 - 3;
                            r2[3] = r2[2]; r2[2] = r2[1]; r2[1] = r2[0]; r2[0] = d;
                            s2 = lz_next_state_match(s2);
                        }
                        (s2, r2)
                    } else {
                        (opt[prev_idx].state, opt[prev_idx].reps)
                    };
                    (lz_next_state_lit(ps), pr)
                } else {
                    (opt[pp].state, opt[pp].reps)
                };
                if pp == cur - 1 {
                    if node.back_prev == 0 { s = lz_next_state_short_rep(s); }
                    else { s = lz_next_state_lit(s); }
                } else {
                    let b = node.back_prev;
                    if b < 4 {
                        let idx = b as usize;
                        let d = r[idx];
                        for j in (1..=idx).rev() { r[j] = r[j - 1]; }
                        r[0] = d;
                        s = lz_next_state_rep(s);
                    } else {
                        let d = b - 3;
                        r[3] = r[2]; r[2] = r[1]; r[1] = r[0]; r[0] = d;
                        s = lz_next_state_match(s);
                    }
                }
                (s, r)
            };
            opt[cur].state = c_state;
            opt[cur].reps = c_reps;

            let cur_price = opt[cur].price;
            if cur_price >= OptNode::INF { continue; }
            let cs = c_state as usize;
            let pos_st = p & 3;
            let m_ctx = ((cs & 15) << 2) | pos_st;
            let prev_b = data[p - 1];
            let r0 = c_reps[0] as usize;
            let match_b = if r0 <= p { data[p - r0] } else { 0 };
            let p_match0 = price_bit(&prices, st.is_match[m_ctx], 0);
            let p_match1 = price_bit(&prices, st.is_match[m_ctx], 1);
            let p_rep_hdr = cur_price + p_match1 + price_bit(&prices, st.is_rep[cs], 1);
            let p_norm_hdr = cur_price + p_match1 + price_bit(&prices, st.is_rep[cs], 0);

            let lit_pr = cur_price + p_match0 + if cs >= 7 && r0 <= p {
                st.price_lit_matched(&prices, prev_b, match_b, data[p])
            } else {
                st.price_lit(&prices, prev_b, data[p])
            };
            let mut next_is_char = false;
            if lit_pr < opt[cur + 1].price {
                opt[cur + 1].price = lit_pr;
                opt[cur + 1].pos_prev = cur as u16;
                opt[cur + 1].back_prev = u32::MAX;
                opt[cur + 1].prev1_is_char = false;
                opt[cur + 1].prev2 = false;
                next_is_char = true;
            }

            if r0 <= p && data[p] == match_b {
                let srep_pr = p_rep_hdr
                    + price_bit(&prices, st.is_rep0[cs], 0)
                    + price_bit(&prices, st.is_rep0_long[m_ctx], 0);
                if srep_pr <= opt[cur + 1].price {
                    opt[cur + 1].price = srep_pr;
                    opt[cur + 1].pos_prev = cur as u16;
                    opt[cur + 1].back_prev = 0;
                    opt[cur + 1].prev1_is_char = false;
                    opt[cur + 1].prev2 = false;
                    next_is_char = false;
                }
            }

            let rem_after_lit = (n - p).saturating_sub(1).min(LZ_MAX_LEN);
            if !next_is_char && r0 <= p + 1 && rem_after_lit >= 2 && cur + 1 < LZ_OPT_LEN && data[p] != match_b {
                let len2 = match_len_at(data, p + 1 - r0, p + 1, rem_after_lit);
                if len2 >= 2 {
                    let s2 = lz_next_state_lit(c_state) as usize;
                    let ps2 = (p + 1) & 3;
                    let mc2 = ((s2 & 15) << 2) | ps2;
                    let pr2 = lit_pr
                        + price_bit(&prices, st.is_match[mc2], 1)
                        + price_bit(&prices, st.is_rep[s2], 1)
                        + price_bit(&prices, st.is_rep0[s2], 0)
                        + price_bit(&prices, st.is_rep0_long[mc2], 1)
                        + LzState::price_len(&prices, &st.len_rep, len2, ps2);
                    let target = cur + 1 + len2;
                    if target <= LZ_OPT_LEN {
                        while len_end < target { len_end += 1; opt[len_end].price = OptNode::INF; }
                        if pr2 < opt[target].price {
                            opt[target].price = pr2;
                            opt[target].pos_prev = (cur + 1) as u16;
                            opt[target].back_prev = 0;
                            opt[target].prev1_is_char = true;
                            opt[target].prev2 = false;
                        }
                    }
                }
            }

            let avail_opt = LZ_OPT_LEN.saturating_sub(cur).min(max_l_cur);
            if avail_opt < 2 { continue; }

            let p_r0 = p_rep_hdr + price_bit(&prices, st.is_rep0[cs], 0) + price_bit(&prices, st.is_rep0_long[m_ctx], 1);
            let p_r123 = p_rep_hdr + price_bit(&prices, st.is_rep0[cs], 1);
            let p_r1 = p_r123 + price_bit(&prices, st.is_rep1[cs], 0);
            let p_r23 = p_r123 + price_bit(&prices, st.is_rep1[cs], 1);
            let p_r2 = p_r23 + price_bit(&prices, st.is_rep2[cs], 0);
            let p_r3 = p_r23 + price_bit(&prices, st.is_rep2[cs], 1);
            let rep_hdrs = [p_r0, p_r1, p_r2, p_r3];

            let mut start_norm_len = 2usize;
            for r in 0..4 {
                let d = c_reps[r] as usize;
                if d == 0 || d > p || d > LZ_WIN { continue; }
                if data[p - d] != data[p] || data[p + 1 - d] != data[p + 1] { continue; }
                let rlen = match_len_at(data, p - d, p, avail_opt);
                if rlen < 2 { continue; }
                let target_max = cur + rlen;
                while len_end < target_max { len_end += 1; opt[len_end].price = OptNode::INF; }
                for l in 2..=rlen {
                    let pr = rep_hdrs[r] + LzState::price_len(&prices, &st.len_rep, l, pos_st);
                    if pr < opt[cur + l].price {
                        opt[cur + l].price = pr;
                        opt[cur + l].pos_prev = cur as u16;
                        opt[cur + l].back_prev = r as u32;
                        opt[cur + l].prev1_is_char = false;
                        opt[cur + l].prev2 = false;
                    }
                }
                if r == 0 { start_norm_len = rlen + 1; }

                if cur + rlen + 2 < LZ_OPT_LEN && p + rlen + 2 <= n {
                    let max_l2 = (n - (p + rlen + 1)).min(LZ_MAX_LEN);
                    if max_l2 >= 2 && d <= p + rlen + 1 {
                        let len2 = match_len_at(data, p + rlen + 1 - d, p + rlen + 1, max_l2);
                        if len2 >= 2 {
                            let s1 = lz_next_state_rep(c_state) as usize;
                            let ps1 = (p + rlen) & 3;
                            let mc1 = ((s1 & 15) << 2) | ps1;
                            let lit_c = price_bit(&prices, st.is_match[mc1], 0)
                                + st.price_lit_matched(&prices, data[p + rlen - 1], data[p + rlen - d], data[p + rlen]);
                            let s2 = lz_next_state_lit(s1 as u8) as usize;
                            let ps2 = (p + rlen + 1) & 3;
                            let mc2 = ((s2 & 15) << 2) | ps2;
                            let pr2 = rep_hdrs[r]
                                + LzState::price_len(&prices, &st.len_rep, rlen, pos_st)
                                + lit_c
                                + price_bit(&prices, st.is_match[mc2], 1)
                                + price_bit(&prices, st.is_rep[s2], 1)
                                + price_bit(&prices, st.is_rep0[s2], 0)
                                + price_bit(&prices, st.is_rep0_long[mc2], 1)
                                + LzState::price_len(&prices, &st.len_rep, len2, ps2);
                            let target = cur + rlen + 1 + len2;
                            if target <= LZ_OPT_LEN {
                                while len_end < target { len_end += 1; opt[len_end].price = OptNode::INF; }
                                if pr2 < opt[target].price {
                                    opt[target].price = pr2;
                                    opt[target].pos_prev = (cur + rlen + 1) as u16;
                                    opt[target].back_prev = 0;
                                    opt[target].prev1_is_char = true;
                                    opt[target].prev2 = true;
                                    opt[target].pos_prev2 = cur as u16;
                                    opt[target].back_prev2 = r as u32;
                                }
                            }
                        }
                    }
                }
            }

            if !matches.is_empty() {
                let mut l_s = start_norm_len;
                for &(ml_raw, md) in &matches {
                    let ml = ml_raw.min(avail_opt);
                    if ml < l_s { continue; }
                    let target_max = cur + ml;
                    while len_end < target_max { len_end += 1; opt[len_end].price = OptNode::INF; }
                    for l in l_s..=ml {
                        let pr = p_norm_hdr
                            + LzState::price_len(&prices, &st.len_match, l, pos_st)
                            + st.price_dist(&prices, md, l);
                        if pr < opt[cur + l].price {
                            opt[cur + l].price = pr;
                            opt[cur + l].pos_prev = cur as u16;
                            opt[cur + l].back_prev = (md + 3) as u32;
                            opt[cur + l].prev1_is_char = false;
                            opt[cur + l].prev2 = false;
                        }
                    }
                    if cur + ml + 2 < LZ_OPT_LEN && p + ml + 2 <= n {
                        let max_l2 = (n - (p + ml + 1)).min(LZ_MAX_LEN);
                        if max_l2 >= 2 && md <= p + ml + 1 {
                            let len2 = match_len_at(data, p + ml + 1 - md, p + ml + 1, max_l2);
                            if len2 >= 2 {
                                let s1 = lz_next_state_match(c_state) as usize;
                                let ps1 = (p + ml) & 3;
                                let mc1 = ((s1 & 15) << 2) | ps1;
                                let lit_c = price_bit(&prices, st.is_match[mc1], 0)
                                    + st.price_lit_matched(&prices, data[p + ml - 1], data[p + ml - md], data[p + ml]);
                                let s2 = lz_next_state_lit(s1 as u8) as usize;
                                let ps2 = (p + ml + 1) & 3;
                                let mc2 = ((s2 & 15) << 2) | ps2;
                                let pr2 = p_norm_hdr
                                    + LzState::price_len(&prices, &st.len_match, ml, pos_st)
                                    + st.price_dist(&prices, md, ml)
                                    + lit_c
                                    + price_bit(&prices, st.is_match[mc2], 1)
                                    + price_bit(&prices, st.is_rep[s2], 1)
                                    + price_bit(&prices, st.is_rep0[s2], 0)
                                    + price_bit(&prices, st.is_rep0_long[mc2], 1)
                                    + LzState::price_len(&prices, &st.len_rep, len2, ps2);
                                let target = cur + ml + 1 + len2;
                                if target <= LZ_OPT_LEN {
                                    while len_end < target { len_end += 1; opt[len_end].price = OptNode::INF; }
                                    if pr2 < opt[target].price {
                                        opt[target].price = pr2;
                                        opt[target].pos_prev = (cur + ml + 1) as u16;
                                        opt[target].back_prev = 0;
                                        opt[target].prev1_is_char = true;
                                        opt[target].prev2 = true;
                                        opt[target].pos_prev2 = cur as u16;
                                        opt[target].back_prev2 = (md + 3) as u32;
                                    }
                                }
                            }
                        }
                    }
                    l_s = ml + 1;
                }
            }
        };

        plan.clear();
        let mut k = final_len;
        while k > 0 {
            let node = opt[k];
            let pp = node.pos_prev as usize;
            plan.push((k - pp, node.back_prev));
            if node.prev1_is_char {
                plan.push((1, u32::MAX));
                if node.prev2 {
                    let p2 = node.pos_prev2 as usize;
                    plan.push(((pp - 1) - p2, node.back_prev2));
                    k = p2;
                } else {
                    k = pp - 1;
                }
            } else {
                k = pp;
            }
        }
        plan.reverse();

        for &(tok_len, tok_back) in &plan {
            lz_emit_token(data, i, tok_len, tok_back, &mut st, &mut rc, &mut state, &mut reps);
            i += tok_len;
        }
    }
    let body = rc.finish();
    // Strictly non-negative competition with Order-1/2 Context-Mixing Arithmetic Coder on dense streams
    if n >= 64 && n <= 3 * 1024 * 1024 && body.len() * 8 > n {
        let cm_body = cm_compress(data);
        if cm_body.len() < body.len() && cm_body.len() + 1 < n {
            let mut out = Vec::with_capacity(cm_body.len() + 1);
            out.push(2);
            out.extend_from_slice(&cm_body);
            return out;
        }
    }
    if body.len() + 1 >= n {
        let mut out = Vec::with_capacity(n + 1); out.push(0); out.extend_from_slice(data); out
    } else {
        let mut out = Vec::with_capacity(body.len() + 1); out.push(1); out.extend_from_slice(&body); out
    }
}

fn lz_decompress(comp: &[u8], orig_len: usize) -> Result<Vec<u8>, String> {
    if orig_len == 0 { return Ok(Vec::new()); }
    if comp.is_empty() { return Err("Empty LZ stream".into()); }
    if comp[0] == 0 {
        if comp.len() < 1 + orig_len { return Err("Truncated raw LZ stream".into()); }
        return Ok(comp[1..1 + orig_len].to_vec());
    }
    if comp[0] == 2 {
        return Ok(cm_decompress(&comp[1..], orig_len));
    }
    let mut rc = RangeDec::new(&comp[1..]);
    let mut st = LzState::new();
    let mut reps = [1usize; 4];
    let mut state = 0usize;
    let mut out = Vec::with_capacity(orig_len);

    while out.len() < orig_len {
        let i = out.len();
        let pos_st = i & 3;
        let m_ctx = ((state & 15) << 2) | pos_st;
        if rc.dec_bit(&mut st.is_match[m_ctx]) == 0 {
            let prev = if i > 0 { out[i - 1] } else { 0 };
            let b = if state >= 7 && reps[0] <= i {
                st.dec_lit_matched(&mut rc, prev, out[i - reps[0]])
            } else {
                st.dec_lit(&mut rc, prev)
            };
            out.push(b);
            state = if state < 4 { 0 } else if state < 10 { state - 3 } else { state - 6 };
        } else if rc.dec_bit(&mut st.is_rep[state]) == 0 {
            let len = st.len_match.dec(&mut rc, pos_st);
            let dist = st.dec_dist(&mut rc, len);
            if dist == 0 || dist > out.len() { return Err(format!("Bad LZ dist {} at {}", dist, out.len())); }
            reps[3] = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = dist;
            state = if state < 7 { 7 } else { 10 };
            for _ in 0..len { let b = out[out.len() - dist]; out.push(b); }
        } else {
            if rc.dec_bit(&mut st.is_rep0[state]) == 0 {
                if rc.dec_bit(&mut st.is_rep0_long[m_ctx]) == 0 {
                    if reps[0] == 0 || reps[0] > out.len() { return Err("Bad short rep0".into()); }
                    let b = out[out.len() - reps[0]]; out.push(b);
                    state = if state < 7 { 9 } else { 11 };
                    continue;
                }
            } else if rc.dec_bit(&mut st.is_rep1[state]) == 0 {
                let d = reps[1]; reps[1] = reps[0]; reps[0] = d;
            } else if rc.dec_bit(&mut st.is_rep2[state]) == 0 {
                let d = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = d;
            } else {
                let d = reps[3]; reps[3] = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = d;
            }
            let len = st.len_rep.dec(&mut rc, pos_st);
            let dist = reps[0];
            if dist == 0 || dist > out.len() { return Err("Bad rep dist".into()); }
            state = if state < 7 { 8 } else { 11 };
            for _ in 0..len { let b = out[out.len() - dist]; out.push(b); }
        }
    }
    Ok(out)
}

// ----------------------------------------------------------------------------
// 4. Schema-columnar: HEADER FACTORIZATION + OR-CLUSTER SCHEMAS + TYPED COLUMNS
// ----------------------------------------------------------------------------
#[derive(Clone, PartialEq, Eq, Hash)]
enum SlotSpec { Lit(Vec<u8>), Var }

#[derive(Clone, PartialEq, Eq, Hash)]
struct Schema {
    delims: Vec<Vec<u8>>, // len = k + 1
    slots: Vec<SlotSpec>, // len = k
}

struct ParsedLine<'a> {
    raw: &'a [u8],
    is_raw_only: bool,
    delims: Vec<&'a [u8]>,
    toks: Vec<&'a [u8]>,
}

#[inline(always)] fn is_pure_digits(b: &[u8]) -> bool { !b.is_empty() && b.iter().all(|c| c.is_ascii_digit()) }
#[inline(always)] fn has_any_digit(b: &[u8]) -> bool { b.iter().any(|c| c.is_ascii_digit()) }
#[inline(always)] fn is_lower_hex(b: &[u8]) -> bool { !b.is_empty() && b.iter().all(|&c| (c >= b'0' && c <= b'9') || (c >= b'a' && c <= b'f')) }
#[inline(always)] fn hex_nibble(c: u8) -> u8 { if c <= b'9' { c - b'0' } else { c - b'a' + 10 } }

fn parse_line(line: &[u8]) -> ParsedLine<'_> {
    if line.is_empty() || line.len() > MAX_LINE_LEN || line.contains(&0) {
        return ParsedLine { raw: line, is_raw_only: true, delims: Vec::new(), toks: Vec::new() };
    }
    let mut delims = Vec::with_capacity(20);
    let mut toks = Vec::with_capacity(20);
    let mut i = 0usize;
    let n = line.len();
    loop {
        let d0 = i;
        while i < n && !line[i].is_ascii_alphanumeric() { i += 1; }
        delims.push(&line[d0..i]);
        if i >= n { break; }
        let t0 = i;
        // Peek ahead across [a-zA-Z0-9._-] to see if this run contains a '.' (IPv4 / hostname / dotted class)
        let mut scan = i;
        let mut dots = 0usize;
        let mut hyphens = 0usize;
        let mut has_alpha = false;
        while scan < n {
            let b = line[scan];
            if b.is_ascii_alphanumeric() || b == b'_' {
                if b.is_ascii_alphabetic() { has_alpha = true; }
                scan += 1;
            } else if (b == b'.' || b == b'-') && scan + 1 < n && line[scan + 1].is_ascii_alphanumeric() {
                if b == b'.' { dots += 1; } else { hyphens += 1; }
                scan += 1;
            } else {
                break;
            }
        }
        // Keep dotted compounds atomic (IPv4 3 dots, hostnames, reverse-DNS, class names)
        // EXCEPT split single-dot pure decimals (e.g. "54.960" sec.ms, "10.30" MM.DD) & non-dotted hyphenated dates ("2017-05-16")
        if dots >= 2 || (dots == 1 && has_alpha) {
            let _ = hyphens;
            i = scan;
        } else {
            // Standard alphanumeric + internal '_' token (preserves ISO dates 2017-05-16 & 54.960 splits)
            while i < n && (line[i].is_ascii_alphanumeric() || line[i] == b'_') { i += 1; }
        }
        toks.push(&line[t0..i]);
        if toks.len() > MAX_TOKS {
            return ParsedLine { raw: line, is_raw_only: true, delims: Vec::new(), toks: Vec::new() };
        }
    }
    if toks.is_empty() {
        return ParsedLine { raw: line, is_raw_only: true, delims: Vec::new(), toks: Vec::new() };
    }
    ParsedLine { raw: line, is_raw_only: false, delims, toks }
}

fn build_body_schema(delims: &[&[u8]], toks: &[&[u8]]) -> Schema {
    let d = delims.iter().map(|s| s.to_vec()).collect();
    let s = toks.iter().map(|&t| {
        if is_pure_digits(t)
            || (t.len() >= 2 && has_any_digit(t))
            || (t.contains(&b'.') && t.contains(&b'-'))
        {
            SlotSpec::Var
        } else {
            SlotSpec::Lit(t.to_vec())
        }
    }).collect();
    Schema { delims: d, slots: s }
}

const COL_CONST: u8 = 0;
const COL_INT_DELTA: u8 = 1;
const COL_DICT_MTF: u8 = 2;
const COL_HEX_RAW: u8 = 3;
const COL_RAW_STR: u8 = 4;
const COL_INT_U8: u8 = 5;
const COL_INT_U16_SPLIT: u8 = 6;
const COL_INT_MTF_DELTA: u8 = 7;
const COL_HMS_DELTA: u8 = 8;
const COL_INT_KEYED_DELTA: u8 = 9;
const COL_DICT_KEYED: u8 = 10;
const COL_SHARED_POOL: u8 = 11;
const COL_INT_D16_SPLIT: u8 = 12;
const COL_INT_KEYED_D16_SPLIT: u8 = 13;
const COL_SUBSPLIT: u8 = 14;
const COL_HMS_FRAC_DELTA: u8 = 15;
const COL_INT_D32_SPLIT: u8 = 16;
const COL_STRUCT_SUBSPLIT: u8 = 17;
const COL_HMS_FRAC_PREFIX: u8 = 18;
const COL_EQ_PREV: u8 = 19;
const COL_HMS_SYNC_INT: u8 = 20;
const SESSION_WIN_LINES: usize = 128;
const MAX_SHARED_POOLS: usize = 8;

fn split_digit_skeleton(s: &[u8]) -> (Vec<&[u8]>, Vec<&[u8]>) {
    let mut lits = Vec::new();
    let mut digs = Vec::new();
    let mut i = 0usize;
    let n = s.len();
    loop {
        let ls = i;
        while i < n && !s[i].is_ascii_digit() { i += 1; }
        lits.push(&s[ls..i]);
        if i >= n { break; }
        let ds = i;
        while i < n && s[i].is_ascii_digit() { i += 1; }
        digs.push(&s[ds..i]);
    }
    (lits, digs)
}

fn fast_est_int_col(vals: &[&[u8]]) -> usize {
    let m = vals.len();
    if m == 0 || vals.iter().all(|&v| v == vals[0]) { return 4; }
    if let Some((_, nums)) = check_int_column(vals) {
        let max_v = *nums.iter().max().unwrap_or(&0);
        let mut dbuf = Vec::with_capacity(m * 2);
        put_uvar(&mut dbuf, nums[0]);
        let mut all_i32_d = true;
        for i in 1..m {
            let d = (nums[i] as i64).wrapping_sub(nums[i - 1] as i64);
            if d < i32::MIN as i64 || d > i32::MAX as i64 { all_i32_d = false; }
            put_uvar(&mut dbuf, zigzag_enc(d));
        }
        let mut best = est_shannon_bytes(&dbuf);
        if max_v <= 255 {
            let u8b: Vec<u8> = nums.iter().map(|&v| v as u8).collect();
            best = best.min(est_shannon_bytes(&u8b));
        } else if max_v <= 65535 {
            let mut hi = Vec::with_capacity(m);
            let mut lo = Vec::with_capacity(m);
            for &v in &nums { hi.push((v >> 8) as u8); lo.push((v & 0xFF) as u8); }
            best = best.min(est_shannon_bytes(&hi) + est_shannon_bytes(&lo));
            hi.clear(); lo.clear();
            hi.push((nums[0] >> 8) as u8); lo.push((nums[0] & 0xFF) as u8);
            for i in 1..m {
                let d = nums[i].wrapping_sub(nums[i - 1]) & 0xFFFF;
                hi.push((d >> 8) as u8); lo.push((d & 0xFF) as u8);
            }
            best = best.min(est_shannon_bytes(&hi) + est_shannon_bytes(&lo));
        } else if all_i32_d && m >= 16 {
            let mut p3 = Vec::with_capacity(m - 1);
            let mut p2 = Vec::with_capacity(m - 1);
            let mut p1 = Vec::with_capacity(m - 1);
            let mut p0 = Vec::with_capacity(m - 1);
            for i in 1..m {
                let u = ((nums[i] as i64).wrapping_sub(nums[i - 1] as i64) as i32) as u32;
                p3.push((u >> 24) as u8); p2.push((u >> 16) as u8);
                p1.push((u >> 8) as u8); p0.push((u & 0xFF) as u8);
            }
            best = best.min(est_shannon_bytes(&p3) + est_shannon_bytes(&p2) + est_shannon_bytes(&p1) + est_shannon_bytes(&p0) + 8);
        }
        best
    } else {
        vals.iter().map(|s| (s.len() * 6 / 10).max(1) + 1).sum()
    }
}

fn split_alnum_subtokens(s: &[u8]) -> (Vec<&[u8]>, Vec<&[u8]>) {
    let mut delims = Vec::new();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let n = s.len();
    loop {
        let ds = i;
        while i < n && !s[i].is_ascii_alphanumeric() { i += 1; }
        delims.push(&s[ds..i]);
        if i >= n { break; }
        let ts = i;
        while i < n && s[i].is_ascii_alphanumeric() { i += 1; }
        toks.push(&s[ts..i]);
    }
    (delims, toks)
}

fn parse_canon_u64(s: &[u8], max_v: u64) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s[0] == b'0') { return None; }
    let mut v = 0u64;
    for &c in s {
        if !c.is_ascii_digit() { return None; }
        v = v * 10 + (c - b'0') as u64;
        if v > max_v { return None; }
    }
    Some(v)
}

fn check_hms_frac_quad(
    h_vals: &[&[u8]], m_vals: &[&[u8]], s_vals: &[&[u8]], f_vals: &[&[u8]],
) -> Option<(u8, Vec<u64>)> {
    let n = h_vals.len();
    if n < 8 { return None; }
    // Variant A: zero-padded 2-digit HH, MM, SS + fixed-width frac (fw in 1..=9)
    let fw0 = f_vals[0].len();
    if fw0 >= 1 && fw0 <= 9 && h_vals[0].len() == 2 && m_vals[0].len() == 2 && s_vals[0].len() == 2 {
        let scale = 10u64.pow(fw0 as u32);
        let mut out = Vec::with_capacity(n);
        let mut ok = true;
        for i in 0..n {
            let hv = h_vals[i]; let mv = m_vals[i]; let sv = s_vals[i]; let fv = f_vals[i];
            if hv.len() != 2 || mv.len() != 2 || sv.len() != 2 || fv.len() != fw0 { ok = false; break; }
            if !hv[0].is_ascii_digit() || !hv[1].is_ascii_digit()
                || !mv[0].is_ascii_digit() || !mv[1].is_ascii_digit()
                || !sv[0].is_ascii_digit() || !sv[1].is_ascii_digit() { ok = false; break; }
            let h = ((hv[0] - b'0') * 10 + (hv[1] - b'0')) as u64;
            let m = ((mv[0] - b'0') * 10 + (mv[1] - b'0')) as u64;
            let s = ((sv[0] - b'0') * 10 + (sv[1] - b'0')) as u64;
            if h > 23 || m > 59 || s > 59 { ok = false; break; }
            let mut frac = 0u64;
            for &c in fv {
                if !c.is_ascii_digit() { ok = false; break; }
                frac = frac * 10 + (c - b'0') as u64;
            }
            if !ok { break; }
            out.push((h * 3600 + m * 60 + s) * scale + frac);
        }
        if ok { return Some((fw0 as u8, out)); }
    }
    // Variant B: canonical unpadded H(0..23), M(0..59), S(0..59), ms(0..999) -> fw = 0 (scale = 1000)
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let h = parse_canon_u64(h_vals[i], 23)?;
        let m = parse_canon_u64(m_vals[i], 59)?;
        let s = parse_canon_u64(s_vals[i], 59)?;
        let ms = parse_canon_u64(f_vals[i], 999)?;
        out.push((h * 3600 + m * 60 + s) * 1000 + ms);
    }
    Some((0u8, out))
}

fn split_date_hour_prefix<'a>(vals: &[&'a [u8]]) -> Option<(Vec<&'a [u8]>, Vec<&'a [u8]>)> {
    if vals.len() < 8 { return None; }
    let mut prefs = Vec::with_capacity(vals.len());
    let mut hrs = Vec::with_capacity(vals.len());
    for &v in vals {
        // Find trailing 1-2 digits preceded by a non-digit separator (e.g. "20171223-22" or "2017-12-23T09")
        let n = v.len();
        if n < 3 { return None; }
        let mut dstart = n;
        while dstart > 0 && v[dstart - 1].is_ascii_digit() { dstart -= 1; }
        let dlen = n - dstart;
        if dlen == 0 || dlen > 2 || dstart == 0 { return None; }
        prefs.push(&v[..dstart]);
        hrs.push(&v[dstart..]);
    }
    Some((prefs, hrs))
}

fn emit_hms_delta(secs: &[u32], st: &mut BlockStreams) {
    let mut dbuf = Vec::with_capacity(secs.len() * 2);
    put_uvar(&mut dbuf, secs[0] as u64);
    for i in 1..secs.len() {
        let mut d = (secs[i] as i64) - (secs[i - 1] as i64);
        if d < -43200 { d += 86400; } else if d > 43200 { d -= 86400; }
        put_uvar(&mut dbuf, zigzag_enc(d));
    }
    st.meta.push(COL_HMS_DELTA);
    put_uvar(&mut st.meta, dbuf.len() as u64);
    st.deltas.extend_from_slice(&dbuf);
}

fn emit_hms_frac_delta(fw: u8, vals: &[u64], st: &mut BlockStreams) {
    let n = vals.len();
    let scale = if fw == 0 { 1000i64 } else { 10i64.pow(fw as u32) };
    let day_mod = 86400i64 * scale;
    let half_day = day_mod / 2;
    let mut dbuf = Vec::with_capacity(n * 3);
    put_uvar(&mut dbuf, vals[0]);
    let mut all_i32 = n >= 16;
    let mut ds_i32: Vec<u32> = if all_i32 { Vec::with_capacity(n - 1) } else { Vec::new() };
    for i in 1..n {
        let mut d = (vals[i] as i64) - (vals[i - 1] as i64);
        if d < -half_day { d += day_mod; } else if d > half_day { d -= day_mod; }
        put_uvar(&mut dbuf, zigzag_enc(d));
        if all_i32 {
            if d < i32::MIN as i64 || d > i32::MAX as i64 { all_i32 = false; }
            else { ds_i32.push((d as i32) as u32); }
        }
    }
    if all_i32 {
        let var_sc = est_shannon_bytes(&dbuf);
        let nm1 = n - 1;
        // Only split into 4 byte planes when varint entropy genuinely exceeds 1.3 B/val (noisy us/ms clocks like BGL)
        if var_sc * 10 > nm1 * 13 {
            let mut sbuf = Vec::with_capacity(nm1 * 4);
            for &u in &ds_i32 { sbuf.push((u >> 24) as u8); }
            for &u in &ds_i32 { sbuf.push((u >> 16) as u8); }
            for &u in &ds_i32 { sbuf.push((u >> 8) as u8); }
            for &u in &ds_i32 { sbuf.push((u & 0xFF) as u8); }
            let sp_sc = est_shannon_bytes(&sbuf[..nm1])
                + est_shannon_bytes(&sbuf[nm1..2 * nm1])
                + est_shannon_bytes(&sbuf[2 * nm1..3 * nm1])
                + est_shannon_bytes(&sbuf[3 * nm1..]) + 8;
            if sp_sc + (var_sc / 64) + 16 < var_sc {
                st.meta.push(COL_HMS_FRAC_DELTA);
                st.meta.push(fw | 0x80);
                put_uvar(&mut st.meta, vals[0]);
                put_uvar(&mut st.meta, sbuf.len() as u64);
                st.hex.extend_from_slice(&sbuf);
                return;
            }
        }
    }
    st.meta.push(COL_HMS_FRAC_DELTA);
    st.meta.push(fw);
    put_uvar(&mut st.meta, dbuf.len() as u64);
    st.deltas.extend_from_slice(&dbuf);
}

#[inline]
fn pack_flags_bits(flags: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; (flags.len() + 7) / 8];
    for (i, &f) in flags.iter().enumerate() {
        if f != 0 { out[i >> 3] |= 1u8 << (i & 7); }
    }
    out
}

#[inline(always)]
fn get_packed_flag(buf: &[u8], idx: usize) -> Result<u8, String> {
    let byte_i = idx >> 3;
    if byte_i >= buf.len() { return Err("Truncated packed flags".into()); }
    Ok((buf[byte_i] >> (idx & 7)) & 1)
}

fn check_hms_triplet(h_vals: &[&[u8]], m_vals: &[&[u8]], s_vals: &[&[u8]]) -> Option<Vec<u32>> {
    let n = h_vals.len();
    if n < 8 { return None; }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let hv = h_vals[i]; let mv = m_vals[i]; let sv = s_vals[i];
        if hv.len() != 2 || mv.len() != 2 || sv.len() != 2 { return None; }
        if !hv[0].is_ascii_digit() || !hv[1].is_ascii_digit()
            || !mv[0].is_ascii_digit() || !mv[1].is_ascii_digit()
            || !sv[0].is_ascii_digit() || !sv[1].is_ascii_digit() { return None; }
        let h = ((hv[0] - b'0') * 10 + (hv[1] - b'0')) as u32;
        let m = ((mv[0] - b'0') * 10 + (mv[1] - b'0')) as u32;
        let s = ((sv[0] - b'0') * 10 + (sv[1] - b'0')) as u32;
        if h > 23 || m > 59 || s > 59 { return None; }
        out.push(h * 3600 + m * 60 + s);
    }
    Some(out)
}

fn parse_canonical_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut val = 0u32;
    let mut digits = 0usize;
    let mut first_zero = false;
    for &b in s {
        if b == b'.' {
            if digits == 0 || (first_zero && digits > 1) || val > 255 || part >= 3 { return None; }
            out[part] = val as u8;
            part += 1; val = 0; digits = 0; first_zero = false;
        } else if b.is_ascii_digit() {
            if digits == 0 && b == b'0' { first_zero = true; }
            val = val * 10 + (b - b'0') as u32;
            digits += 1;
            if digits > 3 || val > 255 { return None; }
        } else {
            return None;
        }
    }
    if part != 3 || digits == 0 || (first_zero && digits > 1) || val > 255 { return None; }
    out[3] = val as u8;
    Some(out)
}

fn check_ipv4_list(vals: &[&[u8]]) -> Option<Vec<[u8; 4]>> {
    if vals.len() < 4 { return None; }
    let mut res = Vec::with_capacity(vals.len());
    for &v in vals { res.push(parse_canonical_ipv4(v)?); }
    Some(res)
}

fn parse_canonical_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 20 { return None; }
    let (neg, digs) = if s[0] == b'-' { (true, &s[1..]) } else { (false, s) };
    if digs.is_empty() || (digs.len() > 1 && digs[0] == b'0') { return None; }
    if neg && digs == b"0" { return None; }
    let mut mag = 0u64;
    for &b in digs {
        if !b.is_ascii_digit() { return None; }
        mag = mag.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    if neg {
        if mag == (i64::MIN as u64) { Some(i64::MIN) }
        else if mag <= (i64::MAX as u64) { Some(-(mag as i64)) }
        else { None }
    } else if mag <= (i64::MAX as u64) {
        Some(mag as i64)
    } else {
        None
    }
}

fn check_prefix_i64_list<'a>(vals: &[&'a [u8]]) -> Option<(&'a [u8], Vec<i64>)> {
    if vals.len() < 8 { return None; }
    let first = vals[0];
    let mut pref = first.len();
    for &v in &vals[1..] {
        pref = pref.min(v.len());
        let mut i = 0;
        while i < pref && first[i] == v[i] { i += 1; }
        pref = i;
        if pref == 0 { break; }
    }
    while pref > 0 && (first[pref - 1].is_ascii_digit() || first[pref - 1] == b'-') {
        pref -= 1;
    }
    let prefix = &first[..pref];
    let mut nums = Vec::with_capacity(vals.len());
    let mut tot_dig_len = 0usize;
    for &v in vals {
        let tail = &v[pref..];
        nums.push(parse_canonical_i64(tail)?);
        tot_dig_len += tail.len();
    }
    if tot_dig_len < vals.len() * 8 { return None; }
    Some((prefix, nums))
}

// Fast Shannon + RLE byte-size estimator (guides optimal MDL column codec selection)
fn est_shannon_bytes(buf: &[u8]) -> usize {
    let n = buf.len();
    if n <= 4 { return n; }
    let mut cnt = [0u32; 256];
    let mut same = 0usize;
    let mut prev = buf[0];
    cnt[prev as usize] += 1;
    for &b in &buf[1..] {
        cnt[b as usize] += 1;
        if b == prev { same += 1; }
        prev = b;
    }
    let nf = n as f64;
    let mut bits = 0.0f64;
    for &c in &cnt {
        if c > 0 {
            let cf = c as f64;
            bits += cf * (nf / cf).log2();
        }
    }
    // Discount runs slightly since LZ/Rep0 collapses repeated consecutive bytes
    let rle_bonus = (same as f64) * 0.45;
    ((bits - rle_bonus).max(nf * 0.08) / 8.0) as usize + 4
}

fn check_int_column(vals: &[&[u8]]) -> Option<(u8, Vec<u64>)> {
    if vals.is_empty() { return None; }
    let first_len = vals[0].len();
    let mut all_same_len = first_len >= 2 && first_len <= 19;
    let mut any_leading_zero = false;
    let mut nums = Vec::with_capacity(vals.len());
    for &v in vals {
        if v.is_empty() || v.len() > 19 || !is_pure_digits(v) { return None; }
        if v.len() != first_len { all_same_len = false; }
        if v.len() > 1 && v[0] == b'0' { any_leading_zero = true; }
        let mut x = 0u64;
        for &c in v { x = x.checked_mul(10)?.checked_add((c - b'0') as u64)?; }
        nums.push(x);
    }
    if any_leading_zero && !all_same_len { return None; }
    let fixed_w = if all_same_len && any_leading_zero { first_len as u8 } else { 0u8 };
    Some((fixed_w, nums))
}

fn check_hex_uniform(vals: &[&[u8]]) -> Option<usize> {
    if vals.is_empty() { return None; }
    let l = vals[0].len();
    if l < 4 || (l & 1) != 0 { return None; }
    for &v in vals { if v.len() != l || !is_lower_hex(v) { return None; } }
    Some(l)
}

fn encode_hex_bytes(vals: &[&[u8]], out: &mut Vec<u8>) {
    for &v in vals {
        let mut i = 0;
        while i + 1 < v.len() {
            out.push((hex_nibble(v[i]) << 4) | hex_nibble(v[i + 1]));
            i += 2;
        }
    }
}

struct BlockStreams {
    meta: Vec<u8>,
    schema_ids: Vec<u8>,
    deltas: Vec<u8>,
    mtf: Vec<u8>,
    dict_strs: Vec<u8>,
    raw_lens: Vec<u8>,
    hex: Vec<u8>,
    raw_lines: Vec<u8>,
}

fn encode_raw_or_subsplit(vals: &[&[u8]], allow_subsplit: bool, st: &mut BlockStreams) {
    let m = vals.len();
    if allow_subsplit && m >= 32 && OPT_USE_SUBSPLIT.load(Ordering::Relaxed) {
        let (d0, t0) = split_alnum_subtokens(vals[0]);
        let k = t0.len();
        if k >= 2 && k <= 12 {
            let mut sub_cols: Vec<Vec<&[u8]>> = (0..k).map(|_| Vec::with_capacity(m)).collect();
            for j in 0..k { sub_cols[j].push(t0[j]); }
            let mut all_match = true;
            for &v in &vals[1..] {
                let (di, ti) = split_alnum_subtokens(v);
                if ti.len() != k || di != d0 { all_match = false; break; }
                for j in 0..k { sub_cols[j].push(ti[j]); }
            }
            if all_match {
                st.meta.push(COL_SUBSPLIT);
                put_uvar(&mut st.meta, k as u64);
                for d in &d0 {
                    put_uvar(&mut st.meta, d.len() as u64);
                    st.meta.extend_from_slice(d);
                }
                let use_hms = OPT_USE_HMS.load(Ordering::Relaxed);
                let mut sub_prev_keys: Vec<(usize, usize, Vec<u32>)> = Vec::new();
                let mut sp = 0usize;
                while sp < k {
                    let mut fused = false;
                    if use_hms
                        && sp + 3 < k
                        && (d0[sp + 1] == b":" || d0[sp + 1] == b".")
                        && d0[sp + 2] == d0[sp + 1]
                        && (d0[sp + 3] == b"." || d0[sp + 3] == b"," || d0[sp + 3] == b":")
                    {
                        if let Some((fw, qvals)) = check_hms_frac_quad(&sub_cols[sp], &sub_cols[sp + 1], &sub_cols[sp + 2], &sub_cols[sp + 3]) {
                            emit_hms_frac_delta(fw, &qvals, st);
                            sp += 4;
                            fused = true;
                        }
                    }
                    if !fused
                        && use_hms
                        && sp + 2 < k
                        && (d0[sp + 1] == b":" || d0[sp + 1] == b".")
                        && d0[sp + 2] == d0[sp + 1]
                    {
                        if let Some(secs) = check_hms_triplet(&sub_cols[sp], &sub_cols[sp + 1], &sub_cols[sp + 2]) {
                            emit_hms_delta(&secs, st);
                            sp += 3;
                            fused = true;
                        }
                    }
                    if !fused {
                        if let Some((nu, rids)) = encode_typed_column_inner(&sub_cols[sp], &sub_prev_keys, &[], false, st) {
                            sub_prev_keys.push((sp, nu, rids));
                        }
                        sp += 1;
                    }
                }
                return;
            }
        }
    }
    st.meta.push(COL_RAW_STR);
    let rl0 = st.raw_lens.len();
    let ds0 = st.dict_strs.len();
    for &s in vals {
        put_uvar(&mut st.raw_lens, s.len() as u64);
        st.dict_strs.extend_from_slice(s);
    }
    put_uvar(&mut st.meta, (st.raw_lens.len() - rl0) as u64);
    put_uvar(&mut st.meta, (st.dict_strs.len() - ds0) as u64);
}

fn encode_typed_column(vals: &[&[u8]], st: &mut BlockStreams) {
    let _ = encode_typed_column_inner(vals, &[], &[], true, st);
}

fn encode_typed_column_with_keys(
    vals: &[&[u8]],
    prev_keys: &[(usize, usize, Vec<u32>)],
    prev_vals: &[(usize, Vec<&[u8]>)],
    st: &mut BlockStreams,
) -> Option<(usize, Vec<u32>)> {
    encode_typed_column_inner(vals, prev_keys, prev_vals, true, st)
}

fn encode_typed_column_inner(
    vals: &[&[u8]],
    prev_keys: &[(usize, usize, Vec<u32>)],
    prev_vals: &[(usize, Vec<&[u8]>)],
    allow_subsplit: bool,
    st: &mut BlockStreams,
) -> Option<(usize, Vec<u32>)> {
    let m = vals.len();
    if m == 0 {
        st.meta.push(COL_CONST);
        put_uvar(&mut st.meta, 0);
        return None;
    }
    // Mode 0: CONST (0 bits/line)
    if vals.iter().all(|&v| v == vals[0]) {
        st.meta.push(COL_CONST);
        put_uvar(&mut st.meta, vals[0].len() as u64);
        st.meta.extend_from_slice(vals[0]);
        return None;
    }

    // Mode 19: COL_EQ_PREV (Column Equality Copy-with-Exceptions — 0 bits/line on exact duplicates)
    if m >= 16 && !prev_vals.is_empty() && OPT_USE_KEYED.load(Ordering::Relaxed) {
        let mut best_eq: Option<(usize, usize)> = None; // (src_col, n_exc)
        let samp_step = (m / 64).max(1);
        for &(scol, ref pvals) in prev_vals {
            if pvals.len() != m { continue; }
            let mut s_eq = 0usize;
            let mut s_tot = 0usize;
            let mut idx = 0usize;
            while idx < m {
                if vals[idx] == pvals[idx] { s_eq += 1; }
                s_tot += 1;
                idx += samp_step;
            }
            if s_eq * 100 < s_tot * 75 { continue; }
            let mut n_exc = 0usize;
            for i in 0..m {
                if vals[i] != pvals[i] { n_exc += 1; }
            }
            if (m - n_exc) * 100 >= m * 85 {
                if best_eq.map(|(_, be)| n_exc < be).unwrap_or(true) {
                    best_eq = Some((scol, n_exc));
                    if n_exc == 0 { break; }
                }
            }
        }
        if let Some((src_col, n_exc)) = best_eq {
            let pvals = &prev_vals.iter().find(|&&(c, _)| c == src_col).unwrap().1;
            st.meta.push(COL_EQ_PREV);
            put_uvar(&mut st.meta, src_col as u64);
            if n_exc == 0 {
                st.meta.push(0);
            } else {
                st.meta.push(1);
                let mut mask = Vec::with_capacity(m);
                let mut excs: Vec<&[u8]> = Vec::with_capacity(n_exc);
                for i in 0..m {
                    if vals[i] == pvals[i] { mask.push(0); }
                    else { mask.push(1); excs.push(vals[i]); }
                }
                let pmask = pack_flags_bits(&mask);
                put_uvar(&mut st.meta, n_exc as u64);
                put_uvar(&mut st.meta, pmask.len() as u64);
                st.mtf.extend_from_slice(&pmask);
                let _ = encode_typed_column_inner(&excs, &[], &[], false, st);
            }
            return None;
        }
    }

    // Candidate 1: INT codecs (INT_DELTA, INT_U8, INT_U16_SPLIT, INT_KEYED_DELTA)
    let int_info = check_int_column(vals);
    let mut best_int_mode = 0u8; // 0 = none
    let mut best_int_score = usize::MAX;
    let mut best_int_fw = 0u8;
    let mut best_int_init = 0u64;
    let mut best_int_buf: Vec<u8> = Vec::new();
    let mut best_int_key_col = 0usize;
    let mut best_int_wrap16 = false;
    if let Some((fw, ref nums)) = int_info {
        best_int_fw = fw;
        best_int_init = nums[0];
        let max_v = *nums.iter().max().unwrap_or(&0);
        // 1A: INT_DELTA (zigzag varints)
        let mut dbuf = Vec::with_capacity(m * 2);
        put_uvar(&mut dbuf, nums[0]);
        let mut all_i32_d = m >= 16;
        for i in 1..m {
            let d = (nums[i] as i64).wrapping_sub(nums[i - 1] as i64);
            if all_i32_d && (d < i32::MIN as i64 || d > i32::MAX as i64) { all_i32_d = false; }
            put_uvar(&mut dbuf, zigzag_enc(d));
        }
        best_int_score = est_shannon_bytes(&dbuf);
        best_int_mode = COL_INT_DELTA;
        best_int_buf = dbuf;

        // 1B: INT_U8 (only when clearly beating INT_DELTA — protects monotonic timestamps)
        if max_v <= 255 {
            let u8buf: Vec<u8> = nums.iter().map(|&v| v as u8).collect();
            let sc = est_shannon_bytes(&u8buf);
            if sc + (m / 32) + 8 < best_int_score {
                best_int_score = sc;
                best_int_mode = COL_INT_U8;
                best_int_buf = u8buf;
            }
        } else if max_v <= 65535 {
            // 1C: INT_U16_SPLIT (all high bytes then all low bytes -> compacts random 16-bit values)
            let mut u16buf = Vec::with_capacity(m * 2);
            for &v in nums { u16buf.push((v >> 8) as u8); }
            for &v in nums { u16buf.push((v & 0xFF) as u8); }
            let sc = est_shannon_bytes(&u16buf[..m]) + est_shannon_bytes(&u16buf[m..]);
            if sc + (m / 32) + 8 < best_int_score {
                best_int_score = sc;
                best_int_mode = COL_INT_U16_SPLIT;
                best_int_buf = u16buf;
            }
            // 1C2: INT_D16_SPLIT (unkeyed mod-65536 delta split hi/lo: +0..+255 all have hi=0x00)
            let mut d16buf = Vec::with_capacity(m * 2);
            d16buf.push((nums[0] >> 8) as u8);
            for i in 1..m {
                let d = nums[i].wrapping_sub(nums[i - 1]) & 0xFFFF;
                d16buf.push((d >> 8) as u8);
            }
            d16buf.push((nums[0] & 0xFF) as u8);
            for i in 1..m {
                let d = nums[i].wrapping_sub(nums[i - 1]) & 0xFFFF;
                d16buf.push((d & 0xFF) as u8);
            }
            let d16_sc = est_shannon_bytes(&d16buf[..m]) + est_shannon_bytes(&d16buf[m..]);
            if d16_sc + (m / 64) + 6 < best_int_score {
                best_int_score = d16_sc;
                best_int_mode = COL_INT_D16_SPLIT;
                best_int_buf = d16buf;
            }
        } else if all_i32_d && best_int_score * 10 > (m - 1) * 13 {
            // 1C3: INT_D32_SPLIT (only for high-entropy >1.3 B/val 24/32-bit counters & timestamps)
            let nm1 = m - 1;
            let mut d32buf = Vec::with_capacity(nm1 * 4);
            for i in 1..m {
                let u = ((nums[i] as i64).wrapping_sub(nums[i - 1] as i64) as i32) as u32;
                d32buf.push((u >> 24) as u8);
            }
            for i in 1..m {
                let u = ((nums[i] as i64).wrapping_sub(nums[i - 1] as i64) as i32) as u32;
                d32buf.push((u >> 16) as u8);
            }
            for i in 1..m {
                let u = ((nums[i] as i64).wrapping_sub(nums[i - 1] as i64) as i32) as u32;
                d32buf.push((u >> 8) as u8);
            }
            for i in 1..m {
                let u = ((nums[i] as i64).wrapping_sub(nums[i - 1] as i64) as i32) as u32;
                d32buf.push((u & 0xFF) as u8);
            }
            let d32_sc = est_shannon_bytes(&d32buf[..nm1])
                + est_shannon_bytes(&d32buf[nm1..2 * nm1])
                + est_shannon_bytes(&d32buf[2 * nm1..3 * nm1])
                + est_shannon_bytes(&d32buf[3 * nm1..]) + 8;
            if d32_sc + (m / 32) + 12 < best_int_score {
                best_int_score = d32_sc;
                best_int_mode = COL_INT_D32_SPLIT;
                best_int_buf = d32buf;
            }
        }

        // 1D: Co-Variate Entity-Keyed Integer Delta (COL_INT_KEYED_DELTA & COL_INT_KEYED_D16_SPLIT)
        // Automatically discovers per-entity monotonic counters/ports/offsets across interleaved clients
        if m >= 16 && !prev_keys.is_empty() && best_int_score > m / 2 + 12 && OPT_USE_KEYED.load(Ordering::Relaxed) {
            let wrap16 = max_v <= 65535 && max_v >= 256;
            let k_start = prev_keys.len().saturating_sub(6);
            for &(k_col, n_keys, ref key_ids) in &prev_keys[k_start..] {
                let mut last_val = vec![0u64; n_keys];
                let mut seen = vec![false; n_keys];
                let mut kdbuf = Vec::with_capacity(m * 2);
                let mut kd16_hi = if wrap16 { Vec::with_capacity(m) } else { Vec::new() };
                let mut kd16_lo = if wrap16 { Vec::with_capacity(m) } else { Vec::new() };
                let mut prev_any = nums[0];
                put_uvar(&mut kdbuf, nums[0]);
                if wrap16 {
                    kd16_hi.push((nums[0] >> 8) as u8);
                    kd16_lo.push((nums[0] & 0xFF) as u8);
                }
                let k0 = key_ids[0] as usize;
                last_val[k0] = nums[0];
                seen[k0] = true;
                for i in 1..m {
                    let kid = key_ids[i] as usize;
                    let pred = if seen[kid] { last_val[kid] } else { prev_any };
                    let raw_d = (nums[i] as i64).wrapping_sub(pred as i64);
                    let d = if wrap16 { ((raw_d & 0xFFFF) as i16) as i64 } else { raw_d };
                    put_uvar(&mut kdbuf, zigzag_enc(d));
                    if wrap16 {
                        let u16d = (raw_d & 0xFFFF) as u16;
                        kd16_hi.push((u16d >> 8) as u8);
                        kd16_lo.push((u16d & 0xFF) as u8);
                    }
                    last_val[kid] = nums[i];
                    seen[kid] = true;
                    prev_any = nums[i];
                }
                let sc = est_shannon_bytes(&kdbuf);
                if sc + (m / 32) + 12 < best_int_score {
                    best_int_score = sc;
                    best_int_mode = COL_INT_KEYED_DELTA;
                    best_int_buf = kdbuf;
                    best_int_key_col = k_col;
                    best_int_wrap16 = wrap16;
                }
                if wrap16 {
                    let sc16 = est_shannon_bytes(&kd16_hi) + est_shannon_bytes(&kd16_lo);
                    if sc16 + (m / 64) + 8 < best_int_score {
                        best_int_score = sc16;
                        best_int_mode = COL_INT_KEYED_D16_SPLIT;
                        kd16_hi.extend_from_slice(&kd16_lo);
                        best_int_buf = kd16_hi;
                        best_int_key_col = k_col;
                        best_int_wrap16 = true;
                    }
                }
            }
        }
    }

    // Candidate 2: DICT_MTF (64-slot Live Entity Register — adaptive abs-id vs rel-age)
    let mut uniq_map: HashMap<&[u8], usize> = HashMap::with_capacity(64);
    let mut uniq_list: Vec<&[u8]> = Vec::new();
    let mut reg: [usize; MTF_REG_SIZE] = [usize::MAX; MTF_REG_SIZE];
    let mut reg_len = 0usize;
    let mut mtf_buf = Vec::with_capacity(m * 2);
    let mut mtf_rel_buf = Vec::with_capacity(m * 2);
    let mut n_mtf_misses = 0usize;
    let mut row_ids: Vec<u32> = Vec::with_capacity(m);
    let mut dict_too_large = false;
    for &v in vals {
        if let Some(&id) = uniq_map.get(v) {
            row_ids.push(id as u32);
            let mut hit = None;
            for r in 0..reg_len { if reg[r] == id { hit = Some(r); break; } }
            if let Some(pos) = hit {
                put_uvar(&mut mtf_buf, (1 + pos) as u64);
                put_uvar(&mut mtf_rel_buf, (1 + pos) as u64);
                for j in (1..=pos).rev() { reg[j] = reg[j - 1]; }
                reg[0] = id;
            } else {
                n_mtf_misses += 1;
                put_uvar(&mut mtf_buf, (1 + MTF_REG_SIZE + id) as u64);
                let rel_age = uniq_list.len() - 1 - id;
                put_uvar(&mut mtf_rel_buf, (1 + MTF_REG_SIZE + rel_age) as u64);
                let lim = reg_len.min(MTF_REG_SIZE - 1);
                for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
                reg[0] = id;
                if reg_len < MTF_REG_SIZE { reg_len += 1; }
            }
        } else {
            let nid = uniq_list.len();
            if nid > (m * 3) / 4 + 16 { dict_too_large = true; break; }
            uniq_list.push(v);
            uniq_map.insert(v, nid);
            row_ids.push(nid as u32);
            put_uvar(&mut mtf_buf, 0);
            put_uvar(&mut mtf_rel_buf, 0);
            let lim = reg_len.min(MTF_REG_SIZE - 1);
            for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
            reg[0] = nid;
            if reg_len < MTF_REG_SIZE { reg_len += 1; }
        }
    }
    let mut mtf_use_rel = false;
    if !dict_too_large && n_mtf_misses >= 64 && uniq_list.len() >= 512 {
        let s_abs = est_shannon_bytes(&mtf_buf);
        let s_rel = est_shannon_bytes(&mtf_rel_buf);
        if s_rel + (s_abs / 20) + 32 < s_abs {
            mtf_buf = mtf_rel_buf;
            mtf_use_rel = true;
        }
    }

    // Candidate 2B: Intra-Schema Functional Dependency Dict (COL_DICT_KEYED)
    let mut best_kd: Option<(usize, usize, Vec<u8>, Vec<u8>, Vec<&[u8]>, Vec<u32>)> = None;
    let dict_cand = if !dict_too_large {
        let hex_w = check_hex_uniform(&uniq_list);
        let ipv4_list = if hex_w.is_none() { check_ipv4_list(&uniq_list) } else { None };
        let pi64_list = if hex_w.is_none() && ipv4_list.is_none() { check_prefix_i64_list(&uniq_list) } else { None };
        let str_est: usize = if let Some(w) = hex_w { uniq_list.len() * (w / 2) }
            else if ipv4_list.is_some() { uniq_list.len() * 3 }
            else if pi64_list.is_some() { uniq_list.len() * 7 }
            else { uniq_list.iter().map(|s| (s.len() * 6 / 10).max(1) + 1).sum() };
        let plain_mtf_est = est_shannon_bytes(&mtf_buf);
        let mut best_mtf_est = plain_mtf_est;

        if m >= 32 && !prev_keys.is_empty() && plain_mtf_est > m / 16 + 24 && OPT_USE_KEYED.load(Ordering::Relaxed) {
            let k_start = prev_keys.len().saturating_sub(6);
            for &(k_col, n_keys, ref key_ids) in &prev_keys[k_start..] {
                let mut last_for_k = vec![u32::MAX; n_keys];
                let mut k_umap: HashMap<&[u8], usize> = HashMap::with_capacity(uniq_list.len());
                let mut k_ulist: Vec<&[u8]> = Vec::with_capacity(uniq_list.len());
                let mut k_reg = [usize::MAX; MTF_REG_SIZE];
                let mut k_rlen = 0usize;
                let mut flags = Vec::with_capacity(m);
                let mut k_mtf = Vec::with_capacity(m);
                let mut k_rids = Vec::with_capacity(m);
                let mut hits = 0usize;
                let mut known = 0usize;
                for i in 0..m {
                    let kid = key_ids[i] as usize;
                    let v = vals[i];
                    if last_for_k[kid] != u32::MAX {
                        known += 1;
                        let pred = last_for_k[kid] as usize;
                        if k_umap.get(v) == Some(&pred) {
                            flags.push(0);
                            k_rids.push(pred as u32);
                            hits += 1;
                            continue;
                        } else {
                            flags.push(1);
                        }
                    }
                    let id = if let Some(&eid) = k_umap.get(v) {
                        let mut hit = None;
                        for r in 0..k_rlen { if k_reg[r] == eid { hit = Some(r); break; } }
                        if let Some(pos) = hit {
                            put_uvar(&mut k_mtf, (1 + pos) as u64);
                            for j in (1..=pos).rev() { k_reg[j] = k_reg[j - 1]; }
                            k_reg[0] = eid;
                        } else {
                            put_uvar(&mut k_mtf, (1 + MTF_REG_SIZE + eid) as u64);
                            let lim = k_rlen.min(MTF_REG_SIZE - 1);
                            for j in (1..=lim).rev() { k_reg[j] = k_reg[j - 1]; }
                            k_reg[0] = eid;
                            if k_rlen < MTF_REG_SIZE { k_rlen += 1; }
                        }
                        eid
                    } else {
                        let nid = k_ulist.len();
                        k_ulist.push(v);
                        k_umap.insert(v, nid);
                        put_uvar(&mut k_mtf, 0);
                        let lim = k_rlen.min(MTF_REG_SIZE - 1);
                        for j in (1..=lim).rev() { k_reg[j] = k_reg[j - 1]; }
                        k_reg[0] = nid;
                        if k_rlen < MTF_REG_SIZE { k_rlen += 1; }
                        nid
                    };
                    k_rids.push(id as u32);
                    last_for_k[kid] = id as u32;
                }
                if known > 0 && hits * 100 >= known * 70 {
                    let pflags = pack_flags_bits(&flags);
                    let sc = est_shannon_bytes(&pflags) + est_shannon_bytes(&k_mtf);
                    if sc + (m / 32) + 16 < best_mtf_est {
                        best_mtf_est = sc;
                        best_kd = Some((k_col, sc, pflags, k_mtf, k_ulist, k_rids));
                    }
                }
            }
        }
        let sc = best_mtf_est + str_est + 6;
        Some((sc, hex_w, ipv4_list, pi64_list))
    } else { None };

    let raw_bytes_est: usize = vals.iter().map(|s| (s.len() * 7 / 10).max(1) + 1).sum();

    // Candidate 3: Structured Digit-Skeleton Subsplit (COL_STRUCT_SUBSPLIT)
    // Competes directly against DICT_MTF and RAW_STR via MDL (compacts R02-M1-N0-C, broadcast_4_piece278, node-25, attempt_...)
    let non_int_best_est = match &dict_cand {
        Some((dsc, _, _, _)) => (*dsc).min(raw_bytes_est),
        None => raw_bytes_est,
    };
    let try_struct = allow_subsplit
        && OPT_USE_SUBSPLIT.load(Ordering::Relaxed)
        && m >= 32
        && best_int_mode == 0
        && match &dict_cand {
            Some((_, hw, ip, p64)) => uniq_list.len() >= 24 && hw.is_none() && ip.is_none() && p64.is_none(),
            None => true,
        };
    let mut struct_win: Option<(Vec<Vec<u8>>, Vec<Vec<&[u8]>>, Vec<&[u8]>, Vec<u8>)> = None;
    if try_struct {
        let step = (m / 256).max(1);
        let mut skel_cnt: HashMap<Vec<&[u8]>, usize> = HashMap::with_capacity(32);
        let mut n_samp = 0usize;
        let mut idx = 0usize;
        while idx < m {
            let (lits, digs) = split_digit_skeleton(vals[idx]);
            if !digs.is_empty() && digs.len() <= 10 {
                *skel_cnt.entry(lits).or_insert(0) += 1;
            }
            n_samp += 1;
            idx += step;
        }
        if let Some((dom_lits, dom_c)) = skel_cnt.into_iter().max_by_key(|&(_, c)| c) {
            if dom_c * 100 >= n_samp * 55 {
                let k = dom_lits.len() - 1;
                let mut sub_digs: Vec<Vec<&[u8]>> = (0..k).map(|_| Vec::with_capacity(m)).collect();
                let mut outliers: Vec<&[u8]> = Vec::new();
                let mut mask: Vec<u8> = Vec::with_capacity(m);
                for &v in vals {
                    let (li, di) = split_digit_skeleton(v);
                    if di.len() == k && li == dom_lits {
                        for j in 0..k { sub_digs[j].push(di[j]); }
                        mask.push(1);
                    } else {
                        outliers.push(v);
                        mask.push(0);
                    }
                }
                let n_match = m - outliers.len();
                if n_match * 100 >= m * 60 && n_match >= 16 {
                    let mut sc = dom_lits.iter().map(|l| l.len() + 1).sum::<usize>() + 10;
                    if !outliers.is_empty() {
                        let pmask = pack_flags_bits(&mask);
                        sc += est_shannon_bytes(&pmask);
                        let out_raw: usize = outliers.iter().map(|s| (s.len() * 6 / 10).max(1) + 1).sum();
                        sc += out_raw.min(outliers.len() * 3 + 32);
                    }
                    for j in 0..k { sc += fast_est_int_col(&sub_digs[j]); }
                    if sc + (m / 32) + 24 < non_int_best_est {
                        let owned_lits: Vec<Vec<u8>> = dom_lits.into_iter().map(|l| l.to_vec()).collect();
                        struct_win = Some((owned_lits, sub_digs, outliers, mask));
                    }
                }
            }
        }
    }

    // True MDL Shannon-entropy model selection
    let pick_int = best_int_mode != 0 && match dict_cand {
        Some((dsc, _, _, _)) => best_int_score <= dsc,
        None => best_int_score < raw_bytes_est,
    };

    if pick_int {
        st.meta.push(best_int_mode);
        st.meta.push(best_int_fw);
        if best_int_mode == COL_INT_KEYED_DELTA {
            st.meta.push(if best_int_wrap16 { 1 } else { 0 });
            put_uvar(&mut st.meta, best_int_key_col as u64);
            put_uvar(&mut st.meta, best_int_buf.len() as u64);
            st.deltas.extend_from_slice(&best_int_buf);
        } else if best_int_mode == COL_INT_KEYED_D16_SPLIT {
            put_uvar(&mut st.meta, best_int_key_col as u64);
            put_uvar(&mut st.meta, best_int_buf.len() as u64);
            st.hex.extend_from_slice(&best_int_buf);
        } else if best_int_mode == COL_INT_D32_SPLIT {
            put_uvar(&mut st.meta, best_int_init);
            put_uvar(&mut st.meta, best_int_buf.len() as u64);
            st.hex.extend_from_slice(&best_int_buf);
        } else if best_int_mode == COL_INT_U8 || best_int_mode == COL_INT_U16_SPLIT || best_int_mode == COL_INT_D16_SPLIT {
            put_uvar(&mut st.meta, best_int_buf.len() as u64);
            st.hex.extend_from_slice(&best_int_buf); // keep st.deltas pure monotonic varints
        } else {
            put_uvar(&mut st.meta, best_int_buf.len() as u64);
            st.deltas.extend_from_slice(&best_int_buf);
        }
        if !dict_too_large && uniq_list.len() >= 2 && uniq_list.len() <= m / 2 {
            Some((uniq_list.len(), row_ids))
        } else {
            None
        }
    } else if let Some((lits, sub_digs, outliers, mask)) = struct_win {
        let k = sub_digs.len();
        let has_out = !outliers.is_empty();
        st.meta.push(COL_STRUCT_SUBSPLIT);
        st.meta.push(if has_out { 1 } else { 0 });
        put_uvar(&mut st.meta, k as u64);
        for l in &lits {
            put_uvar(&mut st.meta, l.len() as u64);
            st.meta.extend_from_slice(l);
        }
        if has_out {
            let n_match = m - outliers.len();
            let pmask = pack_flags_bits(&mask);
            put_uvar(&mut st.meta, n_match as u64);
            put_uvar(&mut st.meta, pmask.len() as u64);
            st.mtf.extend_from_slice(&pmask);
            let _ = encode_typed_column_inner(&outliers, &[], &[], false, st);
        }
        let use_hms = OPT_USE_HMS.load(Ordering::Relaxed);
        let mut sp = 0usize;
        while sp < k {
            let mut fused = false;
            if use_hms
                && sp + 3 < k
                && (lits[sp + 1].as_slice() == b":" || lits[sp + 1].as_slice() == b".")
                && lits[sp + 2] == lits[sp + 1]
                && (lits[sp + 3].as_slice() == b"." || lits[sp + 3].as_slice() == b"," || lits[sp + 3].as_slice() == b":")
            {
                if let Some((fw, qvals)) = check_hms_frac_quad(&sub_digs[sp], &sub_digs[sp + 1], &sub_digs[sp + 2], &sub_digs[sp + 3]) {
                    emit_hms_frac_delta(fw, &qvals, st);
                    sp += 4;
                    fused = true;
                }
            }
            if !fused
                && use_hms
                && sp + 2 < k
                && (lits[sp + 1].as_slice() == b":" || lits[sp + 1].as_slice() == b".")
                && lits[sp + 2] == lits[sp + 1]
            {
                if let Some(secs) = check_hms_triplet(&sub_digs[sp], &sub_digs[sp + 1], &sub_digs[sp + 2]) {
                    emit_hms_delta(&secs, st);
                    sp += 3;
                    fused = true;
                }
            }
            if !fused {
                let _ = encode_typed_column_inner(&sub_digs[sp], &[], &[], false, st);
                sp += 1;
            }
        }
        if !dict_too_large && uniq_list.len() >= 2 && uniq_list.len() <= m / 2 {
            Some((uniq_list.len(), row_ids))
        } else {
            None
        }
    } else if let Some((dsc, hex_w, ipv4_list, pi64_list)) = dict_cand {
        if dsc < raw_bytes_est {
            if let Some((k_col, _, flags, k_mtf, k_ulist, k_rids)) = best_kd {
                let k_hex_w = check_hex_uniform(&k_ulist);
                let k_ipv4 = if k_hex_w.is_none() { check_ipv4_list(&k_ulist) } else { None };
                let k_pi64 = if k_hex_w.is_none() && k_ipv4.is_none() { check_prefix_i64_list(&k_ulist) } else { None };
                st.meta.push(COL_DICT_KEYED);
                put_uvar(&mut st.meta, k_col as u64);
                put_uvar(&mut st.meta, k_ulist.len() as u64);
                if let Some(w) = k_hex_w {
                    st.meta.push(1);
                    put_uvar(&mut st.meta, w as u64);
                    encode_hex_bytes(&k_ulist, &mut st.hex);
                } else if let Some(ips) = k_ipv4 {
                    st.meta.push(2);
                    for oct in 0..4 { for ip in &ips { st.hex.push(ip[oct]); } }
                } else if let Some((pref, nums)) = k_pi64 {
                    st.meta.push(3);
                    put_uvar(&mut st.meta, pref.len() as u64);
                    st.meta.extend_from_slice(pref);
                    for bi in 0..8 { for &v in &nums { st.hex.push(((v as u64) >> (bi * 8)) as u8); } }
                } else {
                    st.meta.push(0);
                    let rl0 = st.raw_lens.len();
                    let ds0 = st.dict_strs.len();
                    for s in &k_ulist {
                        put_uvar(&mut st.raw_lens, s.len() as u64);
                        st.dict_strs.extend_from_slice(s);
                    }
                    put_uvar(&mut st.meta, (st.raw_lens.len() - rl0) as u64);
                    put_uvar(&mut st.meta, (st.dict_strs.len() - ds0) as u64);
                }
                put_uvar(&mut st.meta, flags.len() as u64);
                put_uvar(&mut st.meta, k_mtf.len() as u64);
                st.mtf.extend_from_slice(&flags);
                st.mtf.extend_from_slice(&k_mtf);
                let nu = k_ulist.len();
                if nu >= 2 && nu <= m / 2 { Some((nu, k_rids)) } else { None }
            } else {
                let rel_bit = if mtf_use_rel { 0x80u8 } else { 0u8 };
                st.meta.push(COL_DICT_MTF);
                put_uvar(&mut st.meta, uniq_list.len() as u64);
                if let Some(w) = hex_w {
                    st.meta.push(1 | rel_bit);
                    put_uvar(&mut st.meta, w as u64);
                    put_uvar(&mut st.meta, mtf_buf.len() as u64);
                    encode_hex_bytes(&uniq_list, &mut st.hex);
                } else if let Some(ips) = ipv4_list {
                    // Byte-transposed 4-byte binary IPv4 dictionary (3.75x smaller + subnet compression)
                    st.meta.push(2 | rel_bit);
                    put_uvar(&mut st.meta, mtf_buf.len() as u64);
                    for oct in 0..4 {
                        for ip in &ips { st.hex.push(ip[oct]); }
                    }
                } else if let Some((pref, nums)) = pi64_list {
                    // Byte-transposed 8-byte binary Prefix+i64 dictionary (compacts 64-bit random IDs)
                    st.meta.push(3 | rel_bit);
                    put_uvar(&mut st.meta, pref.len() as u64);
                    st.meta.extend_from_slice(pref);
                    put_uvar(&mut st.meta, mtf_buf.len() as u64);
                    for bi in 0..8 {
                        for &v in &nums { st.hex.push(((v as u64) >> (bi * 8)) as u8); }
                    }
                } else {
                    st.meta.push(0 | rel_bit);
                    let rl0 = st.raw_lens.len();
                    let ds0 = st.dict_strs.len();
                    for s in &uniq_list {
                        put_uvar(&mut st.raw_lens, s.len() as u64);
                        st.dict_strs.extend_from_slice(s);
                    }
                    put_uvar(&mut st.meta, (st.raw_lens.len() - rl0) as u64);
                    put_uvar(&mut st.meta, (st.dict_strs.len() - ds0) as u64);
                    put_uvar(&mut st.meta, mtf_buf.len() as u64);
                }
                st.mtf.extend_from_slice(&mtf_buf);
                let nu = uniq_list.len();
                if nu >= 2 && nu <= m / 2 { Some((nu, row_ids)) } else { None }
            }
        } else if let Some(w) = check_hex_uniform(vals) {
            st.meta.push(COL_HEX_RAW);
            put_uvar(&mut st.meta, w as u64);
            encode_hex_bytes(vals, &mut st.hex);
            None
        } else {
            encode_raw_or_subsplit(vals, allow_subsplit, st);
            None
        }
    } else if let Some(w) = check_hex_uniform(vals) {
        st.meta.push(COL_HEX_RAW);
        put_uvar(&mut st.meta, w as u64);
        encode_hex_bytes(vals, &mut st.hex);
        None
    } else {
        encode_raw_or_subsplit(vals, allow_subsplit, st);
        None
    }
}

struct BlockStats {
    n_schemas: usize,
    n_raw_lines: usize,
    hdr_toks: usize,
}

#[derive(Clone)]
enum HdrDelim {
    Fixed(Vec<u8>),
    SpacePad, // matches b" " or b"  " (handles syslog "Jun  9" vs "Jun 10")
}

impl HdrDelim {
    #[inline(always)]
    fn matches(&self, d: &[u8]) -> bool {
        match self {
            HdrDelim::Fixed(v) => d == v.as_slice(),
            HdrDelim::SpacePad => d == b" " || d == b"  ",
        }
    }
}

fn discover_global_header<'a>(parsed: &[ParsedLine<'a>]) -> (usize, Vec<HdrDelim>) {
    let valid: Vec<&ParsedLine<'a>> = parsed.iter().filter(|p| !p.is_raw_only).collect();
    let nv = valid.len();
    if nv < 16 { return (0, Vec::new()); }
    let thresh = (nv * 3) / 4; // >= 75% lines share this leading delimiter sequence

    let mut best_delims: Vec<HdrDelim> = Vec::new();
    for step in 0..MAX_HDR_TOKS {
        let mut counts: HashMap<&[u8], usize> = HashMap::new();
        for pl in &valid {
            if pl.toks.len() <= step + 1 { continue; }
            let mut ok = true;
            for j in 0..step {
                if !best_delims[j].matches(pl.delims[j]) { ok = false; break; }
            }
            if !ok { continue; }
            *counts.entry(pl.delims[step]).or_insert(0) += 1;
        }
        if let Some((&top_d, &top_c)) = counts.iter().max_by_key(|&(_, &c)| c) {
            if top_c >= thresh {
                best_delims.push(HdrDelim::Fixed(top_d.to_vec()));
            } else {
                let sp1 = *counts.get(b" ".as_slice()).unwrap_or(&0);
                let sp2 = *counts.get(b"  ".as_slice()).unwrap_or(&0);
                if sp1 > 0 && sp2 > 0 && (sp1 + sp2) >= thresh {
                    best_delims.push(HdrDelim::SpacePad);
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }
    let h = best_delims.len();
    (h, best_delims)
}

fn compress_block(lines: &[&[u8]]) -> (Vec<u8>, BlockStats) {
    let n_lines = lines.len();
    let parsed: Vec<ParsedLine<'_>> = lines.iter().map(|&l| parse_line(l)).collect();

    // 1. Discover automatic whitespace-tolerant global header prefix (zero hardcoded formats)
    let (hdr_len, hdr_delims) = discover_global_header(&parsed);
    let mut has_hdr: Vec<bool> = vec![false; n_lines];
    let mut hdr_lines: Vec<usize> = Vec::new();
    if hdr_len > 0 {
        for (li, pl) in parsed.iter().enumerate() {
            if !pl.is_raw_only && pl.toks.len() > hdr_len {
                let mut ok = true;
                for j in 0..hdr_len {
                    if !hdr_delims[j].matches(pl.delims[j]) { ok = false; break; }
                }
                if ok {
                    has_hdr[li] = true;
                    hdr_lines.push(li);
                }
            }
        }
    }

    // 2. Pass A: Build initial BODY schemas (after stripping hdr_len tokens for header-matching lines)
    let mut init_map: HashMap<Schema, usize> = HashMap::with_capacity(256);
    let mut init_schemas: Vec<Schema> = Vec::new();
    let mut init_counts: Vec<usize> = Vec::new();
    let mut line_init_id: Vec<usize> = vec![usize::MAX; n_lines];

    for (li, pl) in parsed.iter().enumerate() {
        if pl.is_raw_only { continue; }
        let start = if has_hdr[li] { hdr_len } else { 0 };
        let sc = build_body_schema(&pl.delims[start..], &pl.toks[start..]);
        let id = if let Some(&existing) = init_map.get(&sc) {
            existing
        } else {
            let nid = init_schemas.len();
            init_schemas.push(sc.clone());
            init_counts.push(0);
            init_map.insert(sc, nid);
            nid
        };
        init_counts[id] += 1;
        line_init_id[li] = id;
    }

    // 3. Pass B: Adaptive OR-Cluster Slot Promotion (logs + nested NDJSON)
    let mut skel_groups: HashMap<Vec<Vec<u8>>, Vec<usize>> = HashMap::new();
    for (sid, sc) in init_schemas.iter().enumerate() {
        skel_groups.entry(sc.delims.clone()).or_default().push(sid);
    }

    let mut promoted_schemas = init_schemas.clone();
    for (_delims, sids) in &skel_groups {
        if sids.len() < 2 { continue; }
        let k = init_schemas[sids[0]].slots.len();
        let mut n_const = 0usize;
        let mut vary_pos = Vec::new();
        for p in 0..k {
            let mut has_var = false;
            let mut uniq: Vec<&[u8]> = Vec::new();
            for &sid in sids {
                match &init_schemas[sid].slots[p] {
                    SlotSpec::Var => { has_var = true; }
                    SlotSpec::Lit(w) => {
                        if !uniq.iter().any(|&u| u == w.as_slice()) { uniq.push(w.as_slice()); }
                    }
                }
            }
            if !has_var && uniq.len() == 1 { n_const += 1; }
            else if (has_var && !uniq.is_empty()) || (!has_var && uniq.len() >= 2) {
                vary_pos.push((p, uniq.len() + if has_var { 1 } else { 0 }));
            }
        }
        let allow = !vary_pos.is_empty() && (
            (n_const >= 2 && vary_pos.len() <= n_const * 2)
            || (n_const == 1 && vary_pos.len() <= 3)
            || (sids.len() >= 6 && vary_pos.len() <= 4)
        );
        if allow {
            for &sid in sids {
                for &(p, _) in &vary_pos {
                    promoted_schemas[sid].slots[p] = SlotSpec::Var;
                }
            }
        }
    }

    // 4. Deduplicate & rank active body schemas (count >= 2)
    let mut fin_map: HashMap<Schema, usize> = HashMap::new();
    let mut fin_schemas: Vec<Schema> = Vec::new();
    let mut fin_counts: Vec<usize> = Vec::new();
    let mut init_to_fin: Vec<usize> = vec![0; init_schemas.len()];
    for (oid, sc) in promoted_schemas.into_iter().enumerate() {
        let fid = if let Some(&e) = fin_map.get(&sc) { e } else {
            let nid = fin_schemas.len();
            fin_schemas.push(sc.clone());
            fin_counts.push(0);
            fin_map.insert(sc, nid);
            nid
        };
        fin_counts[fid] += init_counts[oid];
        init_to_fin[oid] = fid;
    }

    let mut active_order: Vec<(usize, usize)> = fin_counts.iter().enumerate()
        .filter(|&(_, &c)| c >= 2)
        .map(|(id, &c)| (c, id))
        .collect();
    active_order.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    let mut fin_to_out: Vec<usize> = vec![0; fin_schemas.len()];
    let mut out_schemas: Vec<Schema> = Vec::with_capacity(active_order.len());
    for (rank, &(_, fid)) in active_order.iter().enumerate() {
        fin_to_out[fid] = rank + 1;
        out_schemas.push(fin_schemas[fid].clone());
    }

    // Encode each line's combined tag:
    //   code = (body_sid << 1) | (has_hdr as u32)
    //   body_sid == 0 means raw body (if has_hdr==1, only the tail after hdr_len is raw)
    let mut line_code: Vec<u32> = vec![0; n_lines];
    let mut schema_line_lists: Vec<Vec<usize>> = vec![Vec::new(); out_schemas.len()];
    let mut n_raw_lines = 0usize;
    for li in 0..n_lines {
        let hh = if has_hdr[li] { 1u32 } else { 0u32 };
        if line_init_id[li] != usize::MAX {
            let fid = init_to_fin[line_init_id[li]];
            let oid = fin_to_out[fid];
            if oid > 0 {
                line_code[li] = ((oid as u32) << 1) | hh;
                schema_line_lists[oid - 1].push(li);
                continue;
            }
        }
        line_code[li] = hh; // body_sid == 0
        n_raw_lines += 1;
    }

    let mut st = BlockStreams {
        meta: Vec::with_capacity(16384),
        schema_ids: Vec::with_capacity(n_lines * 2 + 64),
        deltas: Vec::with_capacity(n_lines * 4),
        mtf: Vec::with_capacity(n_lines * 4),
        dict_strs: Vec::with_capacity(65536),
        raw_lens: Vec::with_capacity(16384),
        hex: Vec::with_capacity(16384),
        raw_lines: Vec::with_capacity(16384),
    };

    // Write block metadata header + exact schema counts (enables O(1) column spans & instant static count)
    put_uvar(&mut st.meta, n_lines as u64);
    put_uvar(&mut st.meta, hdr_len as u64);
    put_uvar(&mut st.meta, hdr_lines.len() as u64);
    for d in &hdr_delims {
        match d {
            HdrDelim::Fixed(v) => {
                st.meta.push(0);
                put_uvar(&mut st.meta, v.len() as u64);
                st.meta.extend_from_slice(v);
            }
            HdrDelim::SpacePad => {
                st.meta.push(1);
            }
        }
    }
    put_uvar(&mut st.meta, out_schemas.len() as u64);
    for (sidx, sc) in out_schemas.iter().enumerate() {
        put_uvar(&mut st.meta, schema_line_lists[sidx].len() as u64);
        let k = sc.slots.len();
        put_uvar(&mut st.meta, k as u64);
        for d in &sc.delims {
            put_uvar(&mut st.meta, d.len() as u64);
            st.meta.extend_from_slice(d);
        }
        for sl in &sc.slots {
            match sl {
                SlotSpec::Var => st.meta.push(1),
                SlotSpec::Lit(w) => {
                    st.meta.push(0);
                    put_uvar(&mut st.meta, w.len() as u64);
                    st.meta.extend_from_slice(w);
                }
            }
        }
    }

    // Write per-line codes and raw body tails
    for li in 0..n_lines {
        let code = line_code[li];
        put_uvar(&mut st.schema_ids, code as u64);
        if (code >> 1) == 0 {
            if has_hdr[li] {
                // Only store the raw body starting at delims[hdr_len]
                let pl = &parsed[li];
                let base_ptr = pl.raw.as_ptr() as usize;
                let tail_ptr = pl.delims[hdr_len].as_ptr() as usize;
                let tail = &pl.raw[(tail_ptr - base_ptr)..];
                put_uvar(&mut st.raw_lines, tail.len() as u64);
                st.raw_lines.extend_from_slice(tail);
            } else {
                let raw = parsed[li].raw;
                put_uvar(&mut st.raw_lines, raw.len() as u64);
                st.raw_lines.extend_from_slice(raw);
            }
        }
    }

    // Encode global header columns (monotonic across all schemas) + SpacePad delims
    // + automatic HH:MM:SS(.frac) clock fusion + epoch-synced modular fractional clocks + COL_EQ_PREV
    let mut hdr_is_hms = vec![false; hdr_len];
    let use_hms = OPT_USE_HMS.load(Ordering::Relaxed);
    let mut hdr_prev_keys: Vec<(usize, usize, Vec<u32>)> = Vec::new();
    let mut hdr_col_vals: Vec<(usize, Vec<&[u8]>)> = Vec::new();
    let mut hdr_int_vals: Vec<(usize, Vec<u64>)> = Vec::new();
    if hdr_len > 0 && !hdr_lines.is_empty() {
        let mut p = 0usize;
        while p < hdr_len {
            if matches!(hdr_delims[p], HdrDelim::SpacePad) {
                let dvals: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].delims[p]).collect();
                encode_typed_column(&dvals, &mut st);
            }
            let mut fused_hms = false;
            if use_hms
                && p + 3 < hdr_len
                && matches!(&hdr_delims[p + 1], HdrDelim::Fixed(v) if v.as_slice() == b":" || v.as_slice() == b".")
                && matches!(&hdr_delims[p + 2], HdrDelim::Fixed(v2) if matches!(&hdr_delims[p + 1], HdrDelim::Fixed(v1) if v1 == v2))
                && matches!(&hdr_delims[p + 3], HdrDelim::Fixed(v) if v.as_slice() == b"." || v.as_slice() == b"," || v.as_slice() == b":")
            {
                let hv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p]).collect();
                let mv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p + 1]).collect();
                let sv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p + 2]).collect();
                let fv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p + 3]).collect();
                if let Some((fw, qvals)) = check_hms_frac_quad(&hv, &mv, &sv, &fv) {
                    // Check if HH:MM:SS is 100% epoch-synced with an earlier integer header column (COL_HMS_SYNC_INT)
                    let mut synced = false;
                    if fw >= 1 && fw <= 6 && qvals.len() >= 16 && OPT_USE_KEYED.load(Ordering::Relaxed) {
                        let scale = 10u64.pow(fw as u32);
                        for &(ep_col, ref ep_nums) in &hdr_int_vals {
                            if ep_nums.len() != qvals.len() { continue; }
                            let sec0 = (qvals[0] / scale) as i64;
                            let tz_off = (sec0 - (ep_nums[0] % 86400) as i64).rem_euclid(86400);
                            if (1..qvals.len()).all(|i| {
                                ((qvals[i] / scale) as i64 - (ep_nums[i] % 86400) as i64).rem_euclid(86400) == tz_off
                            }) {
                                let nm1 = qvals.len() - 1;
                                let n_planes = if fw <= 4 { 2usize } else { 3usize };
                                let mut fbuf = Vec::with_capacity(nm1 * n_planes);
                                let init_frac = qvals[0] % scale;
                                for pl in (0..n_planes).rev() {
                                    let sh = pl * 8;
                                    for i in 1..qvals.len() {
                                        let a = qvals[i - 1] % scale;
                                        let b = qvals[i] % scale;
                                        let md = if b >= a { b - a } else { b + scale - a };
                                        fbuf.push(((md >> sh) & 0xFF) as u8);
                                    }
                                }
                                st.meta.push(COL_HMS_SYNC_INT);
                                put_uvar(&mut st.meta, ep_col as u64);
                                put_uvar(&mut st.meta, tz_off as u64);
                                st.meta.push(fw);
                                put_uvar(&mut st.meta, init_frac);
                                put_uvar(&mut st.meta, fbuf.len() as u64);
                                st.hex.extend_from_slice(&fbuf);
                                synced = true;
                                break;
                            }
                        }
                    }
                    if !synced {
                        emit_hms_frac_delta(fw, &qvals, &mut st);
                    }
                    hdr_is_hms[p] = true; hdr_is_hms[p + 1] = true; hdr_is_hms[p + 2] = true; hdr_is_hms[p + 3] = true;
                    p += 4;
                    fused_hms = true;
                } else if let Some((prefs, hrs)) = split_date_hour_prefix(&hv) {
                    if let Some((fw, qvals)) = check_hms_frac_quad(&hrs, &mv, &sv, &fv) {
                        st.meta.push(COL_HMS_FRAC_PREFIX);
                        encode_typed_column(&prefs, &mut st);
                        emit_hms_frac_delta(fw, &qvals, &mut st);
                        hdr_is_hms[p] = true; hdr_is_hms[p + 1] = true; hdr_is_hms[p + 2] = true; hdr_is_hms[p + 3] = true;
                        p += 4;
                        fused_hms = true;
                    }
                }
            }
            if !fused_hms
                && use_hms
                && p + 2 < hdr_len
                && matches!(&hdr_delims[p + 1], HdrDelim::Fixed(v) if v.as_slice() == b":" || v.as_slice() == b".")
                && matches!(&hdr_delims[p + 2], HdrDelim::Fixed(v2) if matches!(&hdr_delims[p + 1], HdrDelim::Fixed(v1) if v1 == v2))
            {
                let hv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p]).collect();
                let mv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p + 1]).collect();
                let sv: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p + 2]).collect();
                if let Some(secs) = check_hms_triplet(&hv, &mv, &sv) {
                    emit_hms_delta(&secs, &mut st);
                    hdr_is_hms[p] = true; hdr_is_hms[p + 1] = true; hdr_is_hms[p + 2] = true;
                    p += 3;
                    fused_hms = true;
                }
            }
            if !fused_hms {
                let vals: Vec<&[u8]> = hdr_lines.iter().map(|&li| parsed[li].toks[p]).collect();
                if let Some((_, nums)) = check_int_column(&vals) {
                    if nums.iter().any(|&v| v >= 86400) {
                        hdr_int_vals.push((p, nums));
                    }
                }
                if let Some((nu, rids)) = encode_typed_column_with_keys(&vals, &hdr_prev_keys, &hdr_col_vals, &mut st) {
                    hdr_prev_keys.push((p, nu, rids));
                }
                hdr_col_vals.push((p, vals));
                p += 1;
            }
        }
    }

    // 4B. Automatic Active-Session Header Key + Cross-Schema Shared Entity Pools
    let mut session_hdr_col: Option<usize> = None;
    let use_pools = OPT_USE_POOLS.load(Ordering::Relaxed);
    if use_pools && hdr_len > 0 && hdr_lines.len() >= 64 {
        let mut best_hits = 0usize;
        let mut best_uniq = 0usize;
        for p in 0..hdr_len {
            if hdr_is_hms[p] { continue; }
            let mut last_seen: HashMap<&[u8], usize> = HashMap::with_capacity(256);
            let mut local_hits = 0usize;
            for &li in &hdr_lines {
                let tok = parsed[li].toks[p];
                if let Some(&prev_li) = last_seen.get(tok) {
                    if li - prev_li <= SESSION_WIN_LINES { local_hits += 1; }
                }
                last_seen.insert(tok, li);
            }
            let uniq = last_seen.len();
            if uniq >= 32 && uniq <= hdr_lines.len() / 2 && local_hits * 100 >= hdr_lines.len() * 35 {
                if local_hits > best_hits || (local_hits == best_hits && uniq > best_uniq) {
                    best_hits = local_hits;
                    best_uniq = uniq;
                    session_hdr_col = Some(p);
                }
            }
        }
    }

    // Discover candidate body columns eligible for Cross-Schema Shared Entity Pooling
    struct PoolCand<'a> {
        sidx: usize,
        vcol: usize,
        slot_p: usize,
        m: usize,
        indiv_cost: usize,
        sample: Vec<&'a [u8]>,
    }
    let mut pool_cands: Vec<PoolCand<'_>> = Vec::new();
    for (sidx, sc) in out_schemas.iter().enumerate() {
        if !use_pools { break; }
        let llist = &schema_line_lists[sidx];
        let m = llist.len();
        if m < 16 { continue; }
        let mut vcol = 0usize;
        for (p, sl) in sc.slots.iter().enumerate() {
            if !matches!(sl, SlotSpec::Var) { continue; }
            let vals: Vec<&[u8]> = llist.iter().map(|&li| {
                let off = if has_hdr[li] { hdr_len } else { 0 };
                parsed[li].toks[off + p]
            }).collect();
            if !vals.iter().all(|&v| v == vals[0]) && check_int_column(&vals).is_none() {
                let mut umap: HashMap<&[u8], usize> = HashMap::with_capacity(64);
                let mut ulist: Vec<&[u8]> = Vec::new();
                let mut reg = [usize::MAX; MTF_REG_SIZE];
                let mut rlen = 0usize;
                let mut mbuf = Vec::with_capacity(m);
                let mut too_big = false;
                for &v in &vals {
                    if let Some(&id) = umap.get(v) {
                        let mut hit = None;
                        for r in 0..rlen { if reg[r] == id { hit = Some(r); break; } }
                        if let Some(pos) = hit {
                            put_uvar(&mut mbuf, (1 + pos) as u64);
                            for j in (1..=pos).rev() { reg[j] = reg[j - 1]; }
                            reg[0] = id;
                        } else {
                            let rel_age = ulist.len() - 1 - id;
                            put_uvar(&mut mbuf, (1 + MTF_REG_SIZE + rel_age) as u64);
                            let lim = rlen.min(MTF_REG_SIZE - 1);
                            for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
                            reg[0] = id;
                            if rlen < MTF_REG_SIZE { rlen += 1; }
                        }
                    } else {
                        let nid = ulist.len();
                        if nid > (m * 3) / 4 + 16 { too_big = true; break; }
                        ulist.push(v); umap.insert(v, nid);
                        put_uvar(&mut mbuf, 0);
                        let lim = rlen.min(MTF_REG_SIZE - 1);
                        for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
                        reg[0] = nid;
                        if rlen < MTF_REG_SIZE { rlen += 1; }
                    }
                }
                if !too_big && ulist.len() >= 4 {
                    let hex_w = check_hex_uniform(&ulist);
                    let ipv4 = if hex_w.is_none() { check_ipv4_list(&ulist) } else { None };
                    let str_est: usize = if let Some(w) = hex_w { ulist.len() * (w / 2) }
                        else if ipv4.is_some() { ulist.len() * 3 }
                        else { ulist.iter().map(|s| (s.len() * 6 / 10).max(1) + 1).sum() };
                    let indiv_cost = est_shannon_bytes(&mbuf) + str_est + 6;
                    let sample = ulist.into_iter().take(512).collect();
                    pool_cands.push(PoolCand { sidx, vcol, slot_p: p, m, indiv_cost, sample });
                }
            }
            vcol += 1;
        }
    }
    pool_cands.sort_unstable_by(|a, b| b.m.cmp(&a.m));

    struct CandPool<'a> {
        vocab: std::collections::HashSet<&'a [u8]>,
        members: Vec<(usize, usize, usize)>, // (sidx, vcol, slot_p)
        indiv_sum: usize,
    }
    let mut cand_pools: Vec<CandPool<'_>> = Vec::new();
    for c in pool_cands {
        let mut best_pi = None;
        let mut best_ov = 0usize;
        for (pi, pool) in cand_pools.iter().enumerate() {
            let mut ov = 0usize;
            for &s in &c.sample { if pool.vocab.contains(s) { ov += 1; } }
            let denom = c.sample.len().min(pool.vocab.len()).max(1);
            if ov * 100 >= denom * 35 && ov > best_ov {
                best_ov = ov;
                best_pi = Some(pi);
            }
        }
        if let Some(pi) = best_pi {
            cand_pools[pi].members.push((c.sidx, c.vcol, c.slot_p));
            cand_pools[pi].indiv_sum += c.indiv_cost;
            if cand_pools[pi].vocab.len() < 4096 {
                for s in c.sample { cand_pools[pi].vocab.insert(s); }
            }
        } else if cand_pools.len() < MAX_SHARED_POOLS {
            let mut vocab = std::collections::HashSet::with_capacity(c.sample.len() * 2);
            for s in c.sample { vocab.insert(s); }
            cand_pools.push(CandPool {
                vocab,
                members: vec![(c.sidx, c.vcol, c.slot_p)],
                indiv_sum: c.indiv_cost,
            });
        }
    }

    // Evaluate multi-column pools in chronological line order & activate only strict MDL winners
    struct ActivePool<'a> {
        session_col: Option<usize>,
        rel_age: bool,
        ulist: Vec<&'a [u8]>,
        flags: Vec<u8>,
        mtf: Vec<u8>,
    }
    let mut active_pools: Vec<ActivePool<'_>> = Vec::new();
    let mut col_pool_map: HashMap<(usize, usize), usize> = HashMap::new(); // (sidx, vcol) -> active_pool_id
    let mut col_pool_rids: HashMap<(usize, usize), (usize, Vec<u32>)> = HashMap::new();

    for pool in cand_pools {
        if pool.members.len() < 2 { continue; }
        let mut per_schema: Vec<Vec<(usize, usize)>> = vec![Vec::new(); out_schemas.len()];
        for &(sidx, vcol, slot_p) in &pool.members {
            per_schema[sidx].push((vcol, slot_p));
        }
        for v in &mut per_schema { v.sort_unstable_by_key(|x| x.0); }

        // Helper closure to simulate chronological pool encoding with adaptive abs-id vs rel-age MTF
        let run_pool = |use_sess: Option<usize>| -> (bool, Vec<&[u8]>, Vec<u8>, Vec<u8>, HashMap<(usize, usize), Vec<u32>>) {
            let mut umap: HashMap<&[u8], usize> = HashMap::with_capacity(256);
            let mut ulist: Vec<&[u8]> = Vec::new();
            let mut reg = [usize::MAX; MTF_REG_SIZE];
            let mut rlen = 0usize;
            let mut sess_last: HashMap<&[u8], (usize, usize)> = HashMap::with_capacity(256);
            let mut flags = Vec::new();
            let mut mbuf = Vec::with_capacity(4096);
            let mut mbuf_rel = Vec::with_capacity(4096);
            let mut n_misses = 0usize;
            let mut rids_map: HashMap<(usize, usize), Vec<u32>> = HashMap::new();
            for &(sidx, vcol, _) in &pool.members {
                rids_map.insert((sidx, vcol), Vec::with_capacity(schema_line_lists[sidx].len()));
            }
            for li in 0..n_lines {
                let code = line_code[li] as usize;
                let sid = code >> 1;
                if sid == 0 { continue; }
                let sidx = sid - 1;
                if per_schema[sidx].is_empty() { continue; }
                let hh = (code & 1) != 0;
                let off = if hh { hdr_len } else { 0 };
                let skey = if let Some(hk) = use_sess { if hh { Some(parsed[li].toks[hk]) } else { None } } else { None };
                for &(vcol, slot_p) in &per_schema[sidx] {
                    let v = parsed[li].toks[off + slot_p];
                    if let Some(sk) = skey {
                        if let Some(&(last_id, last_li)) = sess_last.get(sk) {
                            if li - last_li <= SESSION_WIN_LINES {
                                if umap.get(v) == Some(&last_id) {
                                    flags.push(0);
                                    sess_last.insert(sk, (last_id, li));
                                    rids_map.get_mut(&(sidx, vcol)).unwrap().push(last_id as u32);
                                    continue;
                                } else {
                                    flags.push(1);
                                }
                            }
                        }
                    }
                    let id = if let Some(&eid) = umap.get(v) {
                        let mut hit = None;
                        for r in 0..rlen { if reg[r] == eid { hit = Some(r); break; } }
                        if let Some(pos) = hit {
                            put_uvar(&mut mbuf, (1 + pos) as u64);
                            put_uvar(&mut mbuf_rel, (1 + pos) as u64);
                            for j in (1..=pos).rev() { reg[j] = reg[j - 1]; }
                            reg[0] = eid;
                        } else {
                            n_misses += 1;
                            put_uvar(&mut mbuf, (1 + MTF_REG_SIZE + eid) as u64);
                            let rel_age = ulist.len() - 1 - eid;
                            put_uvar(&mut mbuf_rel, (1 + MTF_REG_SIZE + rel_age) as u64);
                            let lim = rlen.min(MTF_REG_SIZE - 1);
                            for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
                            reg[0] = eid;
                            if rlen < MTF_REG_SIZE { rlen += 1; }
                        }
                        eid
                    } else {
                        let nid = ulist.len();
                        ulist.push(v); umap.insert(v, nid);
                        put_uvar(&mut mbuf, 0);
                        put_uvar(&mut mbuf_rel, 0);
                        let lim = rlen.min(MTF_REG_SIZE - 1);
                        for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
                        reg[0] = nid;
                        if rlen < MTF_REG_SIZE { rlen += 1; }
                        nid
                    };
                    if let Some(sk) = skey { sess_last.insert(sk, (id, li)); }
                    rids_map.get_mut(&(sidx, vcol)).unwrap().push(id as u32);
                }
            }
            let mut use_rel = false;
            if n_misses >= 64 && ulist.len() >= 512 {
                let s_abs = est_shannon_bytes(&mbuf);
                let s_rel = est_shannon_bytes(&mbuf_rel);
                if s_rel + (s_abs / 20) + 32 < s_abs {
                    mbuf = mbuf_rel;
                    use_rel = true;
                }
            }
            (use_rel, ulist, flags, mbuf, rids_map)
        };

        let (rel0, u0, f0, m0, r0) = run_pool(None);
        let hex_w0 = check_hex_uniform(&u0);
        let ipv4_0 = if hex_w0.is_none() { check_ipv4_list(&u0) } else { None };
        let pi64_0 = if hex_w0.is_none() && ipv4_0.is_none() { check_prefix_i64_list(&u0) } else { None };
        let dict_est: usize = if let Some(w) = hex_w0 { u0.len() * (w / 2) }
            else if ipv4_0.is_some() { u0.len() * 3 }
            else if pi64_0.is_some() { u0.len() * 7 }
            else { u0.iter().map(|s| (s.len() * 6 / 10).max(1) + 1).sum() };
        let mut best_cost = est_shannon_bytes(&m0) + dict_est + 8;
        let mut best_res = (None, rel0, u0, f0, m0, r0);

        if let Some(hk) = session_hdr_col {
            let (rel1, u1, f1_raw, m1, r1) = run_pool(Some(hk));
            let f1 = pack_flags_bits(&f1_raw);
            let c1 = est_shannon_bytes(&f1) + est_shannon_bytes(&m1) + dict_est + 12;
            if c1 + 32 < best_cost {
                best_cost = c1;
                best_res = (Some(hk), rel1, u1, f1, m1, r1);
            }
        }

        if best_cost + 64 < pool.indiv_sum {
            let pid = active_pools.len();
            let (scol, rel_age, ulist, flags, mtf, rids_map) = best_res;
            let n_u = ulist.len();
            for &(sidx, vcol, _) in &pool.members {
                col_pool_map.insert((sidx, vcol), pid);
            }
            for ((sidx, vcol), rids) in rids_map {
                col_pool_rids.insert((sidx, vcol), (n_u, rids));
            }
            active_pools.push(ActivePool { session_col: scol, rel_age, ulist, flags, mtf });
        }
    }

    // Write active Cross-Schema Shared Entity Pools into meta + streams
    put_uvar(&mut st.meta, active_pools.len() as u64);
    for ap in &active_pools {
        let rel_bit = if ap.rel_age { 0x80u8 } else { 0u8 };
        if let Some(hk) = ap.session_col {
            st.meta.push(1);
            put_uvar(&mut st.meta, hk as u64);
        } else {
            st.meta.push(0);
        }
        put_uvar(&mut st.meta, ap.ulist.len() as u64);
        let hex_w = check_hex_uniform(&ap.ulist);
        let ipv4_list = if hex_w.is_none() { check_ipv4_list(&ap.ulist) } else { None };
        let pi64_list = if hex_w.is_none() && ipv4_list.is_none() { check_prefix_i64_list(&ap.ulist) } else { None };
        if let Some(w) = hex_w {
            st.meta.push(1 | rel_bit);
            put_uvar(&mut st.meta, w as u64);
            encode_hex_bytes(&ap.ulist, &mut st.hex);
        } else if let Some(ips) = ipv4_list {
            st.meta.push(2 | rel_bit);
            for oct in 0..4 { for ip in &ips { st.hex.push(ip[oct]); } }
        } else if let Some((pref, nums)) = pi64_list {
            st.meta.push(3 | rel_bit);
            put_uvar(&mut st.meta, pref.len() as u64);
            st.meta.extend_from_slice(pref);
            for bi in 0..8 { for &v in &nums { st.hex.push(((v as u64) >> (bi * 8)) as u8); } }
        } else {
            st.meta.push(0 | rel_bit);
            let rl0 = st.raw_lens.len();
            let ds0 = st.dict_strs.len();
            for s in &ap.ulist {
                put_uvar(&mut st.raw_lens, s.len() as u64);
                st.dict_strs.extend_from_slice(s);
            }
            put_uvar(&mut st.meta, (st.raw_lens.len() - rl0) as u64);
            put_uvar(&mut st.meta, (st.dict_strs.len() - ds0) as u64);
        }
        put_uvar(&mut st.meta, ap.flags.len() as u64);
        put_uvar(&mut st.meta, ap.mtf.len() as u64);
        st.mtf.extend_from_slice(&ap.flags);
        st.mtf.extend_from_slice(&ap.mtf);
    }

    // Encode each body schema's variable columns (with Cross-Schema Pools + Intra-Schema Keyed Prediction + COL_EQ_PREV)
    for (sidx, sc) in out_schemas.iter().enumerate() {
        let llist = &schema_line_lists[sidx];
        let m = llist.len();
        let mut prev_keys: Vec<(usize, usize, Vec<u32>)> = Vec::new();
        let mut body_col_vals: Vec<(usize, Vec<&[u8]>)> = Vec::new();
        let mut vcol = 0usize;
        for (p, sl) in sc.slots.iter().enumerate() {
            if !matches!(sl, SlotSpec::Var) { continue; }
            let vals: Vec<&[u8]> = llist.iter().map(|&li| {
                let off = if has_hdr[li] { hdr_len } else { 0 };
                parsed[li].toks[off + p]
            }).collect();
            if let Some(&pid) = col_pool_map.get(&(sidx, vcol)) {
                st.meta.push(COL_SHARED_POOL);
                put_uvar(&mut st.meta, pid as u64);
                if let Some((nu, rids)) = col_pool_rids.remove(&(sidx, vcol)) {
                    if nu >= 2 && (nu <= m * 2 || m >= 16) {
                        prev_keys.push((vcol, nu, rids));
                    }
                }
            } else {
                if let Some((nu, rids)) = encode_typed_column_with_keys(&vals, &prev_keys, &body_col_vals, &mut st) {
                    prev_keys.push((vcol, nu, rids));
                }
            }
            if m >= 16 { body_col_vals.push((vcol, vals)); }
            vcol += 1;
        }
    }

    // Compress the 8 homogeneous streams (never skip LZ on hex: UUIDs & SHAs repeat across schemas)
    let streams: [(&Vec<u8>, bool); 8] = [
        (&st.meta, false), (&st.schema_ids, false), (&st.deltas, false), (&st.mtf, false),
        (&st.dict_strs, false), (&st.raw_lens, false), (&st.hex, false), (&st.raw_lines, false),
    ];
    let mut out = Vec::with_capacity(65536);
    out.push(BLK_MODE_LOG);
    for (s, skip_rand) in &streams {
        let c = lz_compress(s, *skip_rand);
        put_u32(&mut out, s.len() as u32);
        put_u32(&mut out, c.len() as u32);
        out.extend_from_slice(&c);
    }

    let stats = BlockStats { n_schemas: out_schemas.len(), n_raw_lines, hdr_toks: hdr_len };
    (out, stats)
}

// ----------------------------------------------------------------------------
// 4B. RECURSIVE JSON/NDJSON TREE-COLUMNAR CODEC (BLK_MODE_JSON)
//     100% Bit-Exact Compact NDJSON | Zero Hardcoded Keys | Auto LCP/LCS
//     + Path-Scoped ObjSchemas + 32-Slot Record-Local Entity Back-References
// ----------------------------------------------------------------------------
const JTAG_NULL: u8 = 0;
const JTAG_FALSE: u8 = 1;
const JTAG_TRUE: u8 = 2;
const JTAG_NUM: u8 = 3;
const JTAG_STR: u8 = 4;
const JTAG_ARR: u8 = 5;
const JTAG_OBJ: u8 = 6;

enum JVal<'a> {
    Null,
    False,
    True,
    Num(&'a [u8]),
    Str(&'a [u8]),
    Arr(Vec<JVal<'a>>),
    Obj(Vec<(&'a [u8], JVal<'a>)>),
}

impl<'a> JVal<'a> {
    #[inline(always)]
    fn tag(&self) -> u8 {
        match self {
            JVal::Null => JTAG_NULL, JVal::False => JTAG_FALSE, JVal::True => JTAG_TRUE,
            JVal::Num(_) => JTAG_NUM, JVal::Str(_) => JTAG_STR,
            JVal::Arr(_) => JTAG_ARR, JVal::Obj(_) => JTAG_OBJ,
        }
    }
}

fn parse_jstr<'a>(s: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= s.len() || s[*pos] != b'"' { return None; }
    *pos += 1;
    let start = *pos;
    while *pos < s.len() {
        let b = s[*pos];
        if b == b'"' {
            let end = *pos;
            *pos += 1;
            return Some(&s[start..end]);
        }
        if b == b'\\' {
            *pos += 2;
            if *pos > s.len() { return None; }
            continue;
        }
        if b < 0x20 { return None; }
        *pos += 1;
    }
    None
}

fn parse_jnum<'a>(s: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    if *pos < s.len() && s[*pos] == b'-' { *pos += 1; }
    if *pos >= s.len() || !s[*pos].is_ascii_digit() { return None; }
    if s[*pos] == b'0' {
        *pos += 1;
    } else {
        while *pos < s.len() && s[*pos].is_ascii_digit() { *pos += 1; }
    }
    if *pos < s.len() && s[*pos] == b'.' {
        *pos += 1;
        if *pos >= s.len() || !s[*pos].is_ascii_digit() { return None; }
        while *pos < s.len() && s[*pos].is_ascii_digit() { *pos += 1; }
    }
    if *pos < s.len() && (s[*pos] == b'e' || s[*pos] == b'E') {
        *pos += 1;
        if *pos < s.len() && (s[*pos] == b'+' || s[*pos] == b'-') { *pos += 1; }
        if *pos >= s.len() || !s[*pos].is_ascii_digit() { return None; }
        while *pos < s.len() && s[*pos].is_ascii_digit() { *pos += 1; }
    }
    Some(&s[start..*pos])
}

fn parse_jval<'a>(s: &'a [u8], pos: &mut usize, depth: usize) -> Option<JVal<'a>> {
    if depth > 48 || *pos >= s.len() { return None; }
    match s[*pos] {
        b'"' => Some(JVal::Str(parse_jstr(s, pos)?)),
        b'{' => {
            *pos += 1;
            let mut fields = Vec::new();
            if *pos < s.len() && s[*pos] == b'}' { *pos += 1; return Some(JVal::Obj(fields)); }
            loop {
                let k = parse_jstr(s, pos)?;
                if *pos >= s.len() || s[*pos] != b':' { return None; }
                *pos += 1;
                let v = parse_jval(s, pos, depth + 1)?;
                fields.push((k, v));
                if *pos >= s.len() { return None; }
                if s[*pos] == b',' { *pos += 1; continue; }
                if s[*pos] == b'}' { *pos += 1; return Some(JVal::Obj(fields)); }
                return None;
            }
        }
        b'[' => {
            *pos += 1;
            let mut elems = Vec::new();
            if *pos < s.len() && s[*pos] == b']' { *pos += 1; return Some(JVal::Arr(elems)); }
            loop {
                let v = parse_jval(s, pos, depth + 1)?;
                elems.push(v);
                if *pos >= s.len() { return None; }
                if s[*pos] == b',' { *pos += 1; continue; }
                if s[*pos] == b']' { *pos += 1; return Some(JVal::Arr(elems)); }
                return None;
            }
        }
        b't' => {
            if *pos + 4 <= s.len() && &s[*pos..*pos + 4] == b"true" { *pos += 4; Some(JVal::True) } else { None }
        }
        b'f' => {
            if *pos + 5 <= s.len() && &s[*pos..*pos + 5] == b"false" { *pos += 5; Some(JVal::False) } else { None }
        }
        b'n' => {
            if *pos + 4 <= s.len() && &s[*pos..*pos + 4] == b"null" { *pos += 4; Some(JVal::Null) } else { None }
        }
        b'-' | b'0'..=b'9' => Some(JVal::Num(parse_jnum(s, pos)?)),
        _ => None,
    }
}

fn parse_compact_json_line<'a>(line: &'a [u8]) -> Option<(JVal<'a>, u8)> {
    let (body, eol) = if line.ends_with(b"\r\n") {
        (&line[..line.len() - 2], 2u8)
    } else if line.ends_with(b"\n") {
        (&line[..line.len() - 1], 1u8)
    } else {
        (line, 0u8)
    };
    if body.len() < 2 || body[0] != b'{' || body[body.len() - 1] != b'}' { return None; }
    let mut pos = 0usize;
    let val = parse_jval(body, &mut pos, 0)?;
    if pos == body.len() && matches!(val, JVal::Obj(_)) { Some((val, eol)) } else { None }
}

fn looks_like_ndjson_block(lines: &[&[u8]]) -> bool {
    let sample = lines.len().min(64);
    if sample < 4 { return false; }
    let mut ok = 0usize;
    for &l in &lines[..sample] {
        let b = if l.ends_with(b"\r\n") { &l[..l.len() - 2] }
            else if l.ends_with(b"\n") { &l[..l.len() - 1] } else { l };
        if b.len() >= 2 && b[0] == b'{' && b[b.len() - 1] == b'}' { ok += 1; }
    }
    ok * 4 >= sample * 3
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct JObjSchema {
    fields: Vec<(Vec<u8>, u8)>, // (key_bytes, val_tag)
}

#[derive(Default)]
struct JPathData<'a> {
    schema_map: HashMap<JObjSchema, u32>,
    schemas: Vec<JObjSchema>,
    obj_sids: Vec<u32>,
    arr_lens: Vec<u32>,
    arr_tags: Vec<u8>,
    num_vals: Vec<&'a [u8]>,
    str_vals: Vec<&'a [u8]>,
}

struct JCollector<'a> {
    child_map: HashMap<(usize, bool, Vec<u8>), usize>,
    paths: Vec<JPathData<'a>>,
}

impl<'a> JCollector<'a> {
    fn new() -> Self {
        Self { child_map: HashMap::with_capacity(256), paths: vec![JPathData::default()] }
    }
    fn intern(&mut self, parent: usize, is_arr: bool, key: &[u8]) -> usize {
        if let Some(&id) = self.child_map.get(&(parent, is_arr, key.to_vec())) { return id; }
        let nid = self.paths.len();
        self.paths.push(JPathData::default());
        self.child_map.insert((parent, is_arr, key.to_vec()), nid);
        nid
    }
    fn collect(&mut self, pid: usize, val: &JVal<'a>) {
        match val {
            JVal::Null | JVal::False | JVal::True => {}
            JVal::Num(s) => self.paths[pid].num_vals.push(s),
            JVal::Str(s) => self.paths[pid].str_vals.push(s),
            JVal::Arr(elems) => {
                self.paths[pid].arr_lens.push(elems.len() as u32);
                for el in elems { self.paths[pid].arr_tags.push(el.tag()); }
                if !elems.is_empty() {
                    let cpid = self.intern(pid, true, &[]);
                    for el in elems { self.collect(cpid, el); }
                }
            }
            JVal::Obj(fields) => {
                let sc = JObjSchema { fields: fields.iter().map(|(k, v)| (k.to_vec(), v.tag())).collect() };
                let sid = if let Some(&id) = self.paths[pid].schema_map.get(&sc) {
                    id
                } else {
                    let nid = self.paths[pid].schemas.len() as u32;
                    self.paths[pid].schemas.push(sc.clone());
                    self.paths[pid].schema_map.insert(sc, nid);
                    nid
                };
                self.paths[pid].obj_sids.push(sid);
                for (k, v) in fields {
                    match v {
                        JVal::Null | JVal::False | JVal::True => {}
                        _ => {
                            let cpid = self.intern(pid, false, k);
                            self.collect(cpid, v);
                        }
                    }
                }
            }
        }
    }
}

fn compute_lcp_lcs<'a>(vals: &[&'a [u8]]) -> (&'a [u8], &'a [u8]) {
    if vals.len() < 4 || vals.iter().all(|&v| v == vals[0]) { return (&[], &[]); }
    let first = vals[0];
    let mut pref = first.len();
    for &v in &vals[1..] {
        pref = pref.min(v.len());
        let mut i = 0;
        while i < pref && first[i] == v[i] { i += 1; }
        pref = i;
        if pref == 0 { break; }
    }
    let mut suff = first.len() - pref;
    for &v in &vals[1..] {
        let rem = v.len() - pref;
        suff = suff.min(rem);
        let mut i = 0;
        while i < suff && first[first.len() - 1 - i] == v[v.len() - 1 - i] { i += 1; }
        suff = i;
        if suff == 0 { break; }
    }
    (&first[..pref], &first[first.len() - suff..])
}

const REC_REG_SIZE: usize = 32;
const REC_ESC: u8 = 0x01;

#[inline(always)]
fn rec_reg_lookup_and_push<'a>(reg: &mut Vec<&'a [u8]>, core: &'a [u8]) -> u8 {
    if core.len() < 3 { return 0; }
    for (idx, &prev) in reg.iter().enumerate() {
        if prev == core {
            let hit = (idx + 1) as u8;
            if idx > 0 {
                reg.remove(idx);
                reg.insert(0, core);
            }
            return hit;
        }
    }
    reg.insert(0, core);
    if reg.len() > REC_REG_SIZE { reg.pop(); }
    0
}

#[inline(always)]
fn rec_reg_push_owned(reg: &mut Vec<Vec<u8>>, core: &[u8]) {
    if core.len() < 3 { return; }
    for idx in 0..reg.len() {
        if reg[idx].as_slice() == core {
            if idx > 0 {
                let v = reg.remove(idx);
                reg.insert(0, v);
            }
            return;
        }
    }
    reg.insert(0, core.to_vec());
    if reg.len() > REC_REG_SIZE { reg.pop(); }
}

// Pure Record-Local Compositional Entity Substitution
// Replaces any >=6-byte substring matching an active record entity in `reg`
// with a 2-byte reference [REC_ESC, reg_idx] (escaping literal REC_ESC as [REC_ESC, 0xFF]).
// Zero hardcoded keys/URLs — 100% general across GitHub, CloudTrail, K8s, OpenTelemetry JSON
fn rec_subst_encode(core: &[u8], reg: &[&[u8]]) -> (Vec<u8>, bool) {
    if core.len() < 8 || reg.is_empty() { return (Vec::new(), false); }
    // Collect candidate register entries (len >= 6, len <= core.len()), sorted longest-first
    let mut cands: [(usize, usize); REC_REG_SIZE] = [(0, 0); REC_REG_SIZE];
    let mut nc = 0usize;
    for (idx, &prev) in reg.iter().enumerate() {
        let l = prev.len();
        if l >= 6 && l <= core.len() {
            cands[nc] = (l, idx);
            nc += 1;
        }
    }
    if nc == 0 { return (Vec::new(), false); }
    // Insertion sort descending by length (nc <= 32, ultra-fast)
    for i in 1..nc {
        let key = cands[i];
        let mut j = i;
        while j > 0 && cands[j - 1].0 < key.0 { cands[j] = cands[j - 1]; j -= 1; }
        cands[j] = key;
    }

    let mut out = Vec::with_capacity(core.len());
    let mut i = 0usize;
    let mut did_sub = false;
    while i < core.len() {
        let rem = core.len() - i;
        let mut matched = None;
        for ci in 0..nc {
            let (l, idx) = cands[ci];
            if l <= rem && core[i] == reg[idx][0] && core[i + l - 1] == reg[idx][l - 1] && &core[i..i + l] == reg[idx] {
                matched = Some((l, idx));
                break;
            }
        }
        if let Some((l, idx)) = matched {
            out.push(REC_ESC);
            out.push(idx as u8);
            i += l;
            did_sub = true;
        } else {
            let b = core[i];
            if b == REC_ESC { out.push(REC_ESC); out.push(0xFF); }
            else { out.push(b); }
            i += 1;
        }
    }
    if did_sub && out.len() + 3 < core.len() { (out, true) } else { (Vec::new(), false) }
}

fn rec_subst_decode(enc: &[u8], reg: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(enc.len() * 2);
    let mut i = 0usize;
    while i < enc.len() {
        let b = enc[i];
        if b == REC_ESC {
            if i + 1 >= enc.len() { return Err("Truncated REC_ESC".into()); }
            let code = enc[i + 1];
            if code == 0xFF { out.push(REC_ESC); }
            else {
                let idx = code as usize;
                if idx >= reg.len() { return Err("Bad REC_ESC reg idx".into()); }
                out.extend_from_slice(&reg[idx]);
            }
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

fn compress_json_block(lines: &[&[u8]]) -> (Vec<u8>, BlockStats) {
    let n_lines = lines.len();
    let mut parsed_lines: Vec<Option<(JVal<'_>, u8)>> = Vec::with_capacity(n_lines);
    let mut col = JCollector::new();
    let mut n_raw_lines = 0usize;

    for &line in lines {
        if let Some((jv, eol)) = parse_compact_json_line(line) {
            col.collect(0, &jv);
            parsed_lines.push(Some((jv, eol)));
        } else {
            parsed_lines.push(None);
            n_raw_lines += 1;
        }
    }

    let n_paths = col.paths.len();
    // Compute automatic LCP/LCS for every Str column
    let mut str_lcp: Vec<&[u8]> = vec![&[]; n_paths];
    let mut str_lcs: Vec<&[u8]> = vec![&[]; n_paths];
    for pid in 0..n_paths {
        let (p, s) = compute_lcp_lcs(&col.paths[pid].str_vals);
        str_lcp[pid] = p;
        str_lcs[pid] = s;
    }

    // Pass 2: Deterministic DFS over each parsed JSON line to compute BOTH:
    //   - Exact Record-Local Entity Back-References (REC_REF: tag 1..=32)
    //   - Compositional Substring Entity Substitution (REC_SUBST: replacing >=6B entities inside URLs/emails/paths)
    let mut num_ref_tags: Vec<Vec<u8>> = (0..n_paths).map(|pid| Vec::with_capacity(col.paths[pid].num_vals.len())).collect();
    let mut str_ref_tags: Vec<Vec<u8>> = (0..n_paths).map(|pid| Vec::with_capacity(col.paths[pid].str_vals.len())).collect();
    let mut str_subst_vals: Vec<Vec<Option<Vec<u8>>>> = (0..n_paths).map(|pid| Vec::with_capacity(col.paths[pid].str_vals.len())).collect();

    fn dfs_rec_ref<'a>(
        pid: usize, val: &JVal<'a>,
        child_map: &HashMap<(usize, bool, Vec<u8>), usize>,
        str_lcp: &[&[u8]], str_lcs: &[&[u8]],
        num_ref_tags: &mut [Vec<u8>],
        str_ref_tags: &mut [Vec<u8>],
        str_subst_vals: &mut [Vec<Option<Vec<u8>>>],
        reg: &mut Vec<&'a [u8]>,
    ) {
        match val {
            JVal::Null | JVal::False | JVal::True => {}
            JVal::Num(s) => {
                let tag = rec_reg_lookup_and_push(reg, s);
                num_ref_tags[pid].push(tag);
            }
            JVal::Str(s) => {
                let lp = str_lcp[pid].len();
                let ls = str_lcs[pid].len();
                let core = &s[lp..s.len() - ls];
                // Check exact match BEFORE mutating reg
                let mut exact_tag = 0u8;
                if core.len() >= 3 {
                    for (idx, &prev) in reg.iter().enumerate() {
                        if prev == core { exact_tag = (idx + 1) as u8; break; }
                    }
                }
                if exact_tag > 0 {
                    str_ref_tags[pid].push(exact_tag);
                    str_subst_vals[pid].push(None);
                } else {
                    let (sub, ok) = rec_subst_encode(core, reg);
                    str_ref_tags[pid].push(0);
                    str_subst_vals[pid].push(if ok { Some(sub) } else { None });
                }
                rec_reg_lookup_and_push(reg, core);
            }
            JVal::Arr(elems) => {
                if !elems.is_empty() {
                    let cpid = child_map[&(pid, true, Vec::new())];
                    for el in elems {
                        dfs_rec_ref(cpid, el, child_map, str_lcp, str_lcs, num_ref_tags, str_ref_tags, str_subst_vals, reg);
                    }
                }
            }
            JVal::Obj(fields) => {
                for (k, v) in fields {
                    match v {
                        JVal::Null | JVal::False | JVal::True => {}
                        _ => {
                            let cpid = child_map[&(pid, false, k.to_vec())];
                            dfs_rec_ref(cpid, v, child_map, str_lcp, str_lcs, num_ref_tags, str_ref_tags, str_subst_vals, reg);
                        }
                    }
                }
            }
        }
    }

    let mut reg: Vec<&[u8]> = Vec::with_capacity(REC_REG_SIZE + 1);
    for pl in &parsed_lines {
        if let Some((jv, _)) = pl {
            reg.clear();
            dfs_rec_ref(0, jv, &col.child_map, &str_lcp, &str_lcs, &mut num_ref_tags, &mut str_ref_tags, &mut str_subst_vals, &mut reg);
        }
    }

    let mut st = BlockStreams {
        meta: Vec::with_capacity(32768),
        schema_ids: Vec::with_capacity(n_lines * 8 + 64),
        deltas: Vec::with_capacity(n_lines * 8),
        mtf: Vec::with_capacity(n_lines * 8),
        dict_strs: Vec::with_capacity(131072),
        raw_lens: Vec::with_capacity(32768),
        hex: Vec::with_capacity(32768),
        raw_lines: Vec::with_capacity(16384),
    };

    // Write JSON block header: n_lines, n_paths, child_map edges, per-path schemas
    put_uvar(&mut st.meta, n_lines as u64);
    put_uvar(&mut st.meta, n_paths as u64);

    // Serialize child_map edges deterministically sorted by child_id (1..n_paths)
    let mut edges: Vec<(usize, usize, bool, Vec<u8>)> = col.child_map.iter()
        .map(|((par, is_arr, k), &cid)| (cid, *par, *is_arr, k.clone()))
        .collect();
    edges.sort_unstable_by_key(|e| e.0);
    for (_cid, par, is_arr, k) in &edges {
        put_uvar(&mut st.meta, *par as u64);
        st.meta.push(if *is_arr { 1 } else { 0 });
        if !*is_arr {
            put_uvar(&mut st.meta, k.len() as u64);
            st.meta.extend_from_slice(k);
        }
    }

    // Write per-line tag (0=RAW, 1=JSON_NOEOL, 2=JSON_LF, 3=JSON_CRLF) into schema_ids & raw lines into raw_lines
    for (li, pl) in parsed_lines.iter().enumerate() {
        if let Some((_, eol)) = pl {
            st.schema_ids.push(1 + *eol);
        } else {
            st.schema_ids.push(0);
            let raw = lines[li];
            put_uvar(&mut st.raw_lines, raw.len() as u64);
            st.raw_lines.extend_from_slice(raw);
        }
    }

    // Write per-path ObjSchemas, structural streams (obj_sids, arr_lens, arr_tags), and typed leaf columns
    let mut tot_schemas = 0usize;
    for pid in 0..n_paths {
        let pd = &col.paths[pid];
        tot_schemas += pd.schemas.len();
        put_uvar(&mut st.meta, pd.schemas.len() as u64);
        for sc in &pd.schemas {
            put_uvar(&mut st.meta, sc.fields.len() as u64);
            for (k, tag) in &sc.fields {
                put_uvar(&mut st.meta, k.len() as u64);
                st.meta.extend_from_slice(k);
                st.meta.push(*tag);
            }
        }
        put_uvar(&mut st.meta, pd.obj_sids.len() as u64);
        for &sid in &pd.obj_sids { put_uvar(&mut st.schema_ids, sid as u64); }

        put_uvar(&mut st.meta, pd.arr_lens.len() as u64);
        for &al in &pd.arr_lens { put_uvar(&mut st.schema_ids, al as u64); }
        put_uvar(&mut st.meta, pd.arr_tags.len() as u64);
        st.schema_ids.extend_from_slice(&pd.arr_tags);

        // Num column for this path
        put_uvar(&mut st.meta, pd.num_vals.len() as u64);
        if !pd.num_vals.is_empty() {
            let tags = &num_ref_tags[pid];
            let n_hits = tags.iter().filter(|&&t| t > 0).count();
            if n_hits * 4 >= pd.num_vals.len() && n_hits >= 4 {
                st.meta.push(1); // use REC_REF
                st.mtf.extend_from_slice(tags);
                let rem: Vec<&[u8]> = pd.num_vals.iter().enumerate()
                    .filter(|&(i, _)| tags[i] == 0).map(|(_, &v)| v).collect();
                put_uvar(&mut st.meta, rem.len() as u64);
                encode_typed_column(&rem, &mut st);
            } else {
                st.meta.push(0);
                encode_typed_column(&pd.num_vals, &mut st);
            }
        }

        // Str column for this path (with auto-LCP/LCS + REC_REF + REC_SUBST)
        // Mode byte: 0 = plain cores, 1 = REC_REF (exact), 2 = REC_SUBST (compositional), 3 = BOTH
        put_uvar(&mut st.meta, pd.str_vals.len() as u64);
        if !pd.str_vals.is_empty() {
            let lp = str_lcp[pid];
            let ls = str_lcs[pid];
            put_uvar(&mut st.meta, lp.len() as u64);
            st.meta.extend_from_slice(lp);
            put_uvar(&mut st.meta, ls.len() as u64);
            st.meta.extend_from_slice(ls);
            let tags = &str_ref_tags[pid];
            let subs = &str_subst_vals[pid];
            let n_hits = tags.iter().filter(|&&t| t > 0).count();
            let n_subs = subs.iter().filter(|o| o.is_some()).count();
            let use_ref = n_hits * 4 >= pd.str_vals.len() && n_hits >= 4;
            let use_sub = n_subs * 8 >= pd.str_vals.len() && n_subs >= 4;
            let mode = (if use_ref { 1u8 } else { 0u8 }) | (if use_sub { 2u8 } else { 0u8 });
            st.meta.push(mode);
            if use_ref { st.mtf.extend_from_slice(tags); }
            let mut owned_bufs: Vec<Vec<u8>> = Vec::new();
            if use_sub {
                for i in 0..pd.str_vals.len() {
                    if use_ref && tags[i] > 0 { continue; }
                    if let Some(ref sb) = subs[i] {
                        owned_bufs.push(sb.clone());
                    } else {
                        let core = &pd.str_vals[i][lp.len()..pd.str_vals[i].len() - ls.len()];
                        // Escape any literal REC_ESC byte so decoder is 100% bijective
                        if core.contains(&REC_ESC) {
                            let mut esc = Vec::with_capacity(core.len() + 4);
                            for &b in core { if b == REC_ESC { esc.push(REC_ESC); esc.push(0xFF); } else { esc.push(b); } }
                            owned_bufs.push(esc);
                        } else {
                            owned_bufs.push(core.to_vec());
                        }
                    }
                }
                if use_ref { put_uvar(&mut st.meta, owned_bufs.len() as u64); }
                let refs: Vec<&[u8]> = owned_bufs.iter().map(|v| v.as_slice()).collect();
                encode_typed_column(&refs, &mut st);
            } else if use_ref {
                let rem: Vec<&[u8]> = pd.str_vals.iter().enumerate()
                    .filter(|&(i, _)| tags[i] == 0)
                    .map(|(_, &v)| &v[lp.len()..v.len() - ls.len()])
                    .collect();
                put_uvar(&mut st.meta, rem.len() as u64);
                encode_typed_column(&rem, &mut st);
            } else {
                let cores: Vec<&[u8]> = pd.str_vals.iter()
                    .map(|&v| &v[lp.len()..v.len() - ls.len()])
                    .collect();
                encode_typed_column(&cores, &mut st);
            }
        }
    }

    let streams: [(&Vec<u8>, bool); 8] = [
        (&st.meta, false), (&st.schema_ids, false), (&st.deltas, false), (&st.mtf, false),
        (&st.dict_strs, false), (&st.raw_lens, false), (&st.hex, false), (&st.raw_lines, false),
    ];
    let mut out = Vec::with_capacity(65536);
    out.push(BLK_MODE_JSON);
    for (s, skip_rand) in &streams {
        let c = lz_compress(s, *skip_rand);
        put_u32(&mut out, s.len() as u32);
        put_u32(&mut out, c.len() as u32);
        out.extend_from_slice(&c);
    }

    let stats = BlockStats { n_schemas: tot_schemas, n_raw_lines, hdr_toks: n_paths };
    (out, stats)
}

fn decompress_json_block(blk_body: &[u8], expected_raw: usize) -> Result<Vec<u8>, String> {
    let slices = read_block_stream_slices(blk_body)?;
    let ds = DecodedStreams {
        meta: lz_decompress(slices[0].1, slices[0].0)?,
        schema_ids: lz_decompress(slices[1].1, slices[1].0)?,
        deltas: lz_decompress(slices[2].1, slices[2].0)?,
        mtf: lz_decompress(slices[3].1, slices[3].0)?,
        dict_strs: lz_decompress(slices[4].1, slices[4].0)?,
        raw_lens: lz_decompress(slices[5].1, slices[5].0)?,
        hex: lz_decompress(slices[6].1, slices[6].0)?,
        raw_lines: lz_decompress(slices[7].1, slices[7].0)?,
    };

    let mut pm = 0usize;
    let n_lines = get_uvar(&ds.meta, &mut pm)? as usize;
    let n_paths = get_uvar(&ds.meta, &mut pm)? as usize;

    let mut child_map: HashMap<(usize, bool, Vec<u8>), usize> = HashMap::with_capacity(n_paths);
    for cid in 1..n_paths {
        let par = get_uvar(&ds.meta, &mut pm)? as usize;
        if pm >= ds.meta.len() { return Err("Truncated jpath".into()); }
        let is_arr = ds.meta[pm] != 0; pm += 1;
        let key = if is_arr { Vec::new() } else {
            let kl = get_uvar(&ds.meta, &mut pm)? as usize;
            if pm + kl > ds.meta.len() { return Err("Truncated jkey".into()); }
            let k = ds.meta[pm..pm + kl].to_vec();
            pm += kl;
            k
        };
        child_map.insert((par, is_arr, key), cid);
    }

    if n_lines > ds.schema_ids.len() { return Err("Truncated jline tags".into()); }
    let line_tags = &ds.schema_ids[..n_lines];
    let mut psid = n_lines;

    struct DecPath {
        schemas: Vec<JObjSchema>,
        obj_sids: Vec<u32>,
        obj_cur: usize,
        arr_lens: Vec<u32>,
        arr_l_cur: usize,
        arr_tags: Vec<u8>,
        arr_t_cur: usize,
        num_ref_tags: Option<Vec<u8>>,
        num_ref_cur: usize,
        num_vals: Vec<Vec<u8>>,
        num_cur: usize,
        str_lcp: Vec<u8>,
        str_lcs: Vec<u8>,
        str_use_subst: bool,
        str_ref_tags: Option<Vec<u8>>,
        str_ref_cur: usize,
        str_vals: Vec<Vec<u8>>,
        str_cur: usize,
    }

    let mut cur = StreamCursors { pd: 0, pmtf: 0, pds: 0, prl: 0, phx: 0 };
    let mut paths: Vec<DecPath> = Vec::with_capacity(n_paths);
    for _pid in 0..n_paths {
        let ns = get_uvar(&ds.meta, &mut pm)? as usize;
        let mut schemas = Vec::with_capacity(ns);
        for _ in 0..ns {
            let nf = get_uvar(&ds.meta, &mut pm)? as usize;
            let mut fields = Vec::with_capacity(nf);
            for _ in 0..nf {
                let kl = get_uvar(&ds.meta, &mut pm)? as usize;
                if pm + kl + 1 > ds.meta.len() { return Err("Truncated jschema".into()); }
                let k = ds.meta[pm..pm + kl].to_vec(); pm += kl;
                let tag = ds.meta[pm]; pm += 1;
                fields.push((k, tag));
            }
            schemas.push(JObjSchema { fields });
        }

        let n_obj = get_uvar(&ds.meta, &mut pm)? as usize;
        let mut obj_sids = Vec::with_capacity(n_obj);
        for _ in 0..n_obj { obj_sids.push(get_uvar(&ds.schema_ids, &mut psid)? as u32); }

        let n_arr = get_uvar(&ds.meta, &mut pm)? as usize;
        let mut arr_lens = Vec::with_capacity(n_arr);
        for _ in 0..n_arr { arr_lens.push(get_uvar(&ds.schema_ids, &mut psid)? as u32); }
        let n_at = get_uvar(&ds.meta, &mut pm)? as usize;
        if psid + n_at > ds.schema_ids.len() { return Err("Truncated jarr tags".into()); }
        let arr_tags = ds.schema_ids[psid..psid + n_at].to_vec();
        psid += n_at;

        let n_num = get_uvar(&ds.meta, &mut pm)? as usize;
        let mut num_ref_tags = None;
        let mut num_vals = Vec::new();
        if n_num > 0 {
            let use_ref = ds.meta[pm]; pm += 1;
            if use_ref != 0 {
                if cur.pmtf + n_num > ds.mtf.len() { return Err("Truncated jnum ref".into()); }
                num_ref_tags = Some(ds.mtf[cur.pmtf..cur.pmtf + n_num].to_vec());
                cur.pmtf += n_num;
                let rem = get_uvar(&ds.meta, &mut pm)? as usize;
                let desc = parse_col_desc(rem, &ds.meta, &mut pm, &mut cur)?;
                num_vals = decode_col_from_desc(rem, &desc, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
            } else {
                let desc = parse_col_desc(n_num, &ds.meta, &mut pm, &mut cur)?;
                num_vals = decode_col_from_desc(n_num, &desc, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
            }
        }

        let n_str = get_uvar(&ds.meta, &mut pm)? as usize;
        let mut str_lcp = Vec::new();
        let mut str_lcs = Vec::new();
        let mut str_use_subst = false;
        let mut str_ref_tags = None;
        let mut str_vals = Vec::new();
        if n_str > 0 {
            let lpl = get_uvar(&ds.meta, &mut pm)? as usize;
            str_lcp = ds.meta[pm..pm + lpl].to_vec(); pm += lpl;
            let lsl = get_uvar(&ds.meta, &mut pm)? as usize;
            str_lcs = ds.meta[pm..pm + lsl].to_vec(); pm += lsl;
            let mode = ds.meta[pm]; pm += 1;
            let use_ref = (mode & 1) != 0;
            str_use_subst = (mode & 2) != 0;
            if use_ref {
                if cur.pmtf + n_str > ds.mtf.len() { return Err("Truncated jstr ref".into()); }
                str_ref_tags = Some(ds.mtf[cur.pmtf..cur.pmtf + n_str].to_vec());
                cur.pmtf += n_str;
                let rem = get_uvar(&ds.meta, &mut pm)? as usize;
                let desc = parse_col_desc(rem, &ds.meta, &mut pm, &mut cur)?;
                str_vals = decode_col_from_desc(rem, &desc, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
            } else {
                let desc = parse_col_desc(n_str, &ds.meta, &mut pm, &mut cur)?;
                str_vals = decode_col_from_desc(n_str, &desc, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
            }
        }

        paths.push(DecPath {
            schemas, obj_sids, obj_cur: 0, arr_lens, arr_l_cur: 0, arr_tags, arr_t_cur: 0,
            num_ref_tags, num_ref_cur: 0, num_vals, num_cur: 0,
            str_lcp, str_lcs, str_use_subst, str_ref_tags, str_ref_cur: 0, str_vals, str_cur: 0,
        });
    }

    fn emit_val(
        pid: usize, tag: u8,
        child_map: &HashMap<(usize, bool, Vec<u8>), usize>,
        paths: &mut [DecPath],
        reg: &mut Vec<Vec<u8>>,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        match tag {
            JTAG_NULL => out.extend_from_slice(b"null"),
            JTAG_FALSE => out.extend_from_slice(b"false"),
            JTAG_TRUE => out.extend_from_slice(b"true"),
            JTAG_NUM => {
                let p = &mut paths[pid];
                let core: Vec<u8> = if let Some(ref tags) = p.num_ref_tags {
                    let rt = tags[p.num_ref_cur]; p.num_ref_cur += 1;
                    if rt > 0 { reg[(rt - 1) as usize].clone() }
                    else { let v = p.num_vals[p.num_cur].clone(); p.num_cur += 1; v }
                } else {
                    let v = p.num_vals[p.num_cur].clone(); p.num_cur += 1; v
                };
                out.extend_from_slice(&core);
                rec_reg_push_owned(reg, &core);
            }
            JTAG_STR => {
                let p = &mut paths[pid];
                let core: Vec<u8> = if let Some(ref tags) = p.str_ref_tags {
                    let rt = tags[p.str_ref_cur]; p.str_ref_cur += 1;
                    if rt > 0 {
                        reg[(rt - 1) as usize].clone()
                    } else {
                        let raw_v = &p.str_vals[p.str_cur]; p.str_cur += 1;
                        if p.str_use_subst { rec_subst_decode(raw_v, reg)? } else { raw_v.clone() }
                    }
                } else {
                    let raw_v = &p.str_vals[p.str_cur]; p.str_cur += 1;
                    if p.str_use_subst { rec_subst_decode(raw_v, reg)? } else { raw_v.clone() }
                };
                out.push(b'"');
                out.extend_from_slice(&p.str_lcp);
                out.extend_from_slice(&core);
                out.extend_from_slice(&p.str_lcs);
                out.push(b'"');
                rec_reg_push_owned(reg, &core);
            }
            JTAG_ARR => {
                let len = {
                    let p = &mut paths[pid];
                    let l = p.arr_lens[p.arr_l_cur] as usize; p.arr_l_cur += 1; l
                };
                out.push(b'[');
                if len > 0 {
                    let cpid = child_map[&(pid, true, Vec::new())];
                    let tags: Vec<u8> = {
                        let p = &mut paths[pid];
                        let t = p.arr_tags[p.arr_t_cur..p.arr_t_cur + len].to_vec();
                        p.arr_t_cur += len;
                        t
                    };
                    for (i, etag) in tags.into_iter().enumerate() {
                        if i > 0 { out.push(b','); }
                        emit_val(cpid, etag, child_map, paths, reg, out)?;
                    }
                }
                out.push(b']');
            }
            JTAG_OBJ => {
                let fields = {
                    let p = &mut paths[pid];
                    let sid = p.obj_sids[p.obj_cur] as usize; p.obj_cur += 1;
                    p.schemas[sid].fields.clone()
                };
                out.push(b'{');
                for (i, (k, ftag)) in fields.into_iter().enumerate() {
                    if i > 0 { out.push(b','); }
                    out.push(b'"'); out.extend_from_slice(&k); out.extend_from_slice(b"\":");
                    match ftag {
                        JTAG_NULL => out.extend_from_slice(b"null"),
                        JTAG_FALSE => out.extend_from_slice(b"false"),
                        JTAG_TRUE => out.extend_from_slice(b"true"),
                        _ => {
                            let cpid = child_map[&(pid, false, k)];
                            emit_val(cpid, ftag, child_map, paths, reg, out)?;
                        }
                    }
                }
                out.push(b'}');
            }
            _ => return Err(format!("Bad jtag {}", tag)),
        }
        Ok(())
    }

    let mut out = Vec::with_capacity(expected_raw);
    let mut pr = 0usize;
    let mut reg: Vec<Vec<u8>> = Vec::with_capacity(REC_REG_SIZE + 1);
    for &ltag in line_tags {
        if ltag == 0 {
            let rl = get_uvar(&ds.raw_lines, &mut pr)? as usize;
            if pr + rl > ds.raw_lines.len() { return Err("Truncated jraw line".into()); }
            out.extend_from_slice(&ds.raw_lines[pr..pr + rl]);
            pr += rl;
        } else {
            reg.clear();
            emit_val(0, JTAG_OBJ, &child_map, &mut paths, &mut reg, &mut out)?;
            if ltag == 2 { out.push(b'\n'); }
            else if ltag == 3 { out.extend_from_slice(b"\r\n"); }
        }
    }
    Ok(out)
}

fn compress_block_auto(lines: &[&[u8]]) -> (Vec<u8>, BlockStats) {
    if OPT_RAW_LZ.load(Ordering::Relaxed) {
        let tot: usize = lines.iter().map(|l| l.len()).sum();
        let mut raw = Vec::with_capacity(tot);
        for l in lines { raw.extend_from_slice(l); }
        let comp = lz_compress(&raw, false);
        let mut out = Vec::with_capacity(1 + comp.len());
        out.push(BLK_MODE_RAW_LZ);
        out.extend_from_slice(&comp);
        return (out, BlockStats { n_schemas: 0, n_raw_lines: lines.len(), hdr_toks: 0 });
    }
    if looks_like_ndjson_block(lines) { compress_json_block(lines) } else { compress_block(lines) }
}

struct DecodedStreams {
    meta: Vec<u8>, schema_ids: Vec<u8>, deltas: Vec<u8>, mtf: Vec<u8>,
    dict_strs: Vec<u8>, raw_lens: Vec<u8>, hex: Vec<u8>, raw_lines: Vec<u8>,
}

fn read_block_stream_slices<'a>(blk: &'a [u8]) -> Result<[(usize, &'a [u8]); 8], String> {
    let mut pos = 0usize;
    let mut res = [(0usize, &blk[0..0]); 8];
    for k in 0..8 {
        let orig_l = get_u32(blk, &mut pos)? as usize;
        let comp_l = get_u32(blk, &mut pos)? as usize;
        if pos + comp_l > blk.len() { return Err("Truncated block stream".into()); }
        res[k] = (orig_l, &blk[pos..pos + comp_l]);
        pos += comp_l;
    }
    Ok(res)
}

#[derive(Clone)]
enum PoolDictKind {
    Str { rl_off: usize, ds_off: usize, ds_len: usize },
    Hex { w: usize, hex_off: usize },
    Ipv4 { hex_off: usize },
    PrefixI64 { prefix: Vec<u8>, hex_off: usize },
}

#[derive(Clone)]
struct PoolDesc {
    session_col: Option<usize>,
    rel_age: bool,
    u: usize,
    dict_kind: PoolDictKind,
    flags_off: usize,
    flags_len: usize,
    mtf_off: usize,
    mtf_len: usize,
}

#[derive(Clone)]
enum ColDesc {
    Const(Vec<u8>),
    IntDelta { fw: u8, off: usize, len: usize },
    IntMtfDelta { fw: u8, mtf_off: usize, mtf_len: usize, del_off: usize, del_len: usize },
    HmsPart { part: u8, off: usize, len: usize }, // 0=HH, 1=MM, 2=SS sharing one fused HH:MM:SS delta stream
    HmsFracPart { part: u8, fw: u8, split_hex: bool, init_val: u64, off: usize, len: usize },
    HmsFracPrefixedHour { prefix_col: Box<ColDesc>, hms: Box<ColDesc> },
    HmsSyncPart { part: u8, ep_col: usize, tz_off: u64, fw: u8, init_frac: u64, hex_off: usize, len: usize },
    EqPrev { src_col: usize, n_exc: usize, mask_off: usize, mask_len: usize, exc_col: Option<Box<ColDesc>> },
    SubSplit { delims: Vec<Vec<u8>>, cols: Vec<ColDesc> },
    StructSubSplit {
        lits: Vec<Vec<u8>>,
        n_match: usize,
        mask_off: usize,
        mask_len: usize,
        outlier_col: Option<Box<ColDesc>>,
        cols: Vec<ColDesc>,
    },
    IntU8 { fw: u8, hex_off: usize, len: usize },
    IntU16Split { fw: u8, hex_off: usize, len: usize },
    IntD16Split { fw: u8, hex_off: usize, len: usize },
    IntD32Split { fw: u8, init_val: u64, hex_off: usize, len: usize },
    IntKeyedDelta { fw: u8, wrap16: bool, key_col: usize, off: usize, len: usize },
    IntKeyedD16Split { fw: u8, key_col: usize, hex_off: usize, len: usize },
    DictMtfHex { u: usize, w: usize, rel_age: bool, hex_off: usize, mtf_off: usize, mtf_len: usize },
    DictMtfIpv4 { u: usize, rel_age: bool, hex_off: usize, mtf_off: usize, mtf_len: usize },
    DictMtfPrefixI64 { u: usize, rel_age: bool, prefix: Vec<u8>, hex_off: usize, mtf_off: usize, mtf_len: usize },
    DictMtfStr { u: usize, rel_age: bool, rl_off: usize, ds_off: usize, ds_len: usize, mtf_off: usize, mtf_len: usize },
    DictKeyedHex { key_col: usize, u: usize, w: usize, hex_off: usize, flags_off: usize, flags_len: usize, mtf_off: usize, mtf_len: usize },
    DictKeyedIpv4 { key_col: usize, u: usize, hex_off: usize, flags_off: usize, flags_len: usize, mtf_off: usize, mtf_len: usize },
    DictKeyedPrefixI64 { key_col: usize, u: usize, prefix: Vec<u8>, hex_off: usize, flags_off: usize, flags_len: usize, mtf_off: usize, mtf_len: usize },
    DictKeyedStr { key_col: usize, u: usize, rl_off: usize, ds_off: usize, ds_len: usize, flags_off: usize, flags_len: usize, mtf_off: usize, mtf_len: usize },
    SharedPool { pool_id: usize },
    HexRaw { w: usize, hex_off: usize },
    RawStr { rl_off: usize, ds_off: usize, ds_len: usize },
}

struct BlockMeta {
    n_lines: usize,
    hdr_len: usize,
    n_hdr_lines: usize,
    hdr_delims: Vec<HdrDelim>,
    hdr_delim_cols: Vec<Option<ColDesc>>,
    schemas: Vec<Schema>,
    schema_counts: Vec<usize>,
    hdr_cols: Vec<ColDesc>,
    pools: Vec<PoolDesc>,
    schema_cols: Vec<Vec<ColDesc>>,
}

struct StreamCursors { pd: usize, pmtf: usize, pds: usize, prl: usize, phx: usize }

fn parse_col_desc(m: usize, meta: &[u8], pm: &mut usize, cur: &mut StreamCursors) -> Result<ColDesc, String> {
    if *pm >= meta.len() { return Err("Truncated col mode".into()); }
    let mode = meta[*pm]; *pm += 1;
    match mode {
        COL_CONST => {
            let cl = get_uvar(meta, pm)? as usize;
            if *pm + cl > meta.len() { return Err("Truncated const".into()); }
            let val = meta[*pm..*pm + cl].to_vec();
            *pm += cl;
            Ok(ColDesc::Const(val))
        }
        COL_INT_DELTA => {
            if *pm >= meta.len() { return Err("Truncated fw".into()); }
            let fw = meta[*pm]; *pm += 1;
            let len = get_uvar(meta, pm)? as usize;
            let off = cur.pd; cur.pd += len;
            Ok(ColDesc::IntDelta { fw, off, len })
        }
        COL_INT_MTF_DELTA => {
            if *pm >= meta.len() { return Err("Truncated fw".into()); }
            let fw = meta[*pm]; *pm += 1;
            let mtf_len = get_uvar(meta, pm)? as usize;
            let del_len = get_uvar(meta, pm)? as usize;
            let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
            let del_off = cur.pd; cur.pd += del_len;
            Ok(ColDesc::IntMtfDelta { fw, mtf_off, mtf_len, del_off, del_len })
        }
        COL_INT_U8 => {
            if *pm >= meta.len() { return Err("Truncated fw".into()); }
            let fw = meta[*pm]; *pm += 1;
            let len = get_uvar(meta, pm)? as usize;
            let hex_off = cur.phx; cur.phx += len;
            Ok(ColDesc::IntU8 { fw, hex_off, len })
        }
        COL_INT_U16_SPLIT => {
            if *pm >= meta.len() { return Err("Truncated fw".into()); }
            let fw = meta[*pm]; *pm += 1;
            let len = get_uvar(meta, pm)? as usize;
            let hex_off = cur.phx; cur.phx += len;
            Ok(ColDesc::IntU16Split { fw, hex_off, len })
        }
        COL_INT_D16_SPLIT => {
            if *pm >= meta.len() { return Err("Truncated fw".into()); }
            let fw = meta[*pm]; *pm += 1;
            let len = get_uvar(meta, pm)? as usize;
            let hex_off = cur.phx; cur.phx += len;
            Ok(ColDesc::IntD16Split { fw, hex_off, len })
        }
        COL_INT_D32_SPLIT => {
            if *pm >= meta.len() { return Err("Truncated d32 fw".into()); }
            let fw = meta[*pm]; *pm += 1;
            let init_val = get_uvar(meta, pm)?;
            let len = get_uvar(meta, pm)? as usize;
            let hex_off = cur.phx; cur.phx += len;
            Ok(ColDesc::IntD32Split { fw, init_val, hex_off, len })
        }
        COL_INT_KEYED_DELTA => {
            if *pm + 2 > meta.len() { return Err("Truncated keyed delta".into()); }
            let fw = meta[*pm]; *pm += 1;
            let wrap16 = meta[*pm] != 0; *pm += 1;
            let key_col = get_uvar(meta, pm)? as usize;
            let len = get_uvar(meta, pm)? as usize;
            let off = cur.pd; cur.pd += len;
            Ok(ColDesc::IntKeyedDelta { fw, wrap16, key_col, off, len })
        }
        COL_INT_KEYED_D16_SPLIT => {
            if *pm >= meta.len() { return Err("Truncated keyed d16".into()); }
            let fw = meta[*pm]; *pm += 1;
            let key_col = get_uvar(meta, pm)? as usize;
            let len = get_uvar(meta, pm)? as usize;
            let hex_off = cur.phx; cur.phx += len;
            Ok(ColDesc::IntKeyedD16Split { fw, key_col, hex_off, len })
        }
        COL_DICT_KEYED => {
            let key_col = get_uvar(meta, pm)? as usize;
            let u = get_uvar(meta, pm)? as usize;
            if *pm >= meta.len() { return Err("Truncated dict keyed kind".into()); }
            let kind = meta[*pm]; *pm += 1;
            if kind == 1 {
                let w = get_uvar(meta, pm)? as usize;
                let flags_len = get_uvar(meta, pm)? as usize;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let hex_off = cur.phx; cur.phx += u * (w / 2);
                let flags_off = cur.pmtf; cur.pmtf += flags_len;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictKeyedHex { key_col, u, w, hex_off, flags_off, flags_len, mtf_off, mtf_len })
            } else if kind == 2 {
                let flags_len = get_uvar(meta, pm)? as usize;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let hex_off = cur.phx; cur.phx += u * 4;
                let flags_off = cur.pmtf; cur.pmtf += flags_len;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictKeyedIpv4 { key_col, u, hex_off, flags_off, flags_len, mtf_off, mtf_len })
            } else if kind == 3 {
                let pl = get_uvar(meta, pm)? as usize;
                if *pm + pl > meta.len() { return Err("Truncated keyed pi64 prefix".into()); }
                let prefix = meta[*pm..*pm + pl].to_vec(); *pm += pl;
                let flags_len = get_uvar(meta, pm)? as usize;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let hex_off = cur.phx; cur.phx += u * 8;
                let flags_off = cur.pmtf; cur.pmtf += flags_len;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictKeyedPrefixI64 { key_col, u, prefix, hex_off, flags_off, flags_len, mtf_off, mtf_len })
            } else {
                let rl_len = get_uvar(meta, pm)? as usize;
                let ds_len = get_uvar(meta, pm)? as usize;
                let flags_len = get_uvar(meta, pm)? as usize;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let rl_off = cur.prl; cur.prl += rl_len;
                let ds_off = cur.pds; cur.pds += ds_len;
                let flags_off = cur.pmtf; cur.pmtf += flags_len;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictKeyedStr { key_col, u, rl_off, ds_off, ds_len, flags_off, flags_len, mtf_off, mtf_len })
            }
        }
        COL_SHARED_POOL => {
            let pool_id = get_uvar(meta, pm)? as usize;
            Ok(ColDesc::SharedPool { pool_id })
        }
        COL_DICT_MTF => {
            let u = get_uvar(meta, pm)? as usize;
            if *pm >= meta.len() { return Err("Truncated hex flag".into()); }
            let raw_kind = meta[*pm]; *pm += 1;
            let rel_age = (raw_kind & 0x80) != 0;
            let kind = raw_kind & 0x7F;
            if kind == 1 {
                let w = get_uvar(meta, pm)? as usize;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let hex_off = cur.phx; cur.phx += u * (w / 2);
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictMtfHex { u, w, rel_age, hex_off, mtf_off, mtf_len })
            } else if kind == 2 {
                let mtf_len = get_uvar(meta, pm)? as usize;
                let hex_off = cur.phx; cur.phx += u * 4;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictMtfIpv4 { u, rel_age, hex_off, mtf_off, mtf_len })
            } else if kind == 3 {
                let pl = get_uvar(meta, pm)? as usize;
                if *pm + pl > meta.len() { return Err("Truncated pi64 prefix".into()); }
                let prefix = meta[*pm..*pm + pl].to_vec(); *pm += pl;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let hex_off = cur.phx; cur.phx += u * 8;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictMtfPrefixI64 { u, rel_age, prefix, hex_off, mtf_off, mtf_len })
            } else {
                let rl_len = get_uvar(meta, pm)? as usize;
                let ds_len = get_uvar(meta, pm)? as usize;
                let mtf_len = get_uvar(meta, pm)? as usize;
                let rl_off = cur.prl; cur.prl += rl_len;
                let ds_off = cur.pds; cur.pds += ds_len;
                let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
                Ok(ColDesc::DictMtfStr { u, rel_age, rl_off, ds_off, ds_len, mtf_off, mtf_len })
            }
        }
        COL_HEX_RAW => {
            let w = get_uvar(meta, pm)? as usize;
            let hex_off = cur.phx; cur.phx += m * (w / 2);
            Ok(ColDesc::HexRaw { w, hex_off })
        }
        COL_RAW_STR => {
            let rl_len = get_uvar(meta, pm)? as usize;
            let ds_len = get_uvar(meta, pm)? as usize;
            let rl_off = cur.prl; cur.prl += rl_len;
            let ds_off = cur.pds; cur.pds += ds_len;
            Ok(ColDesc::RawStr { rl_off, ds_off, ds_len })
        }
        COL_SUBSPLIT => {
            let k = get_uvar(meta, pm)? as usize;
            let mut delims = Vec::with_capacity(k + 1);
            for _ in 0..=k {
                let dl = get_uvar(meta, pm)? as usize;
                if *pm + dl > meta.len() { return Err("Truncated subsplit delim".into()); }
                delims.push(meta[*pm..*pm + dl].to_vec());
                *pm += dl;
            }
            let mut cols = Vec::with_capacity(k);
            let mut sp = 0usize;
            while sp < k {
                if *pm < meta.len() && meta[*pm] == COL_HMS_FRAC_DELTA {
                    *pm += 1;
                    if *pm >= meta.len() { return Err("Truncated subsplit hms_frac fw".into()); }
                    let raw_fw = meta[*pm]; *pm += 1;
                    let split_hex = (raw_fw & 0x80) != 0;
                    let fw = raw_fw & 0x7F;
                    let (init_val, off, len) = if split_hex {
                        let iv = get_uvar(meta, pm)?;
                        let l = get_uvar(meta, pm)? as usize;
                        let o = cur.phx; cur.phx += l;
                        (iv, o, l)
                    } else {
                        let l = get_uvar(meta, pm)? as usize;
                        let o = cur.pd; cur.pd += l;
                        (0u64, o, l)
                    };
                    for pt in 0..4u8 { cols.push(ColDesc::HmsFracPart { part: pt, fw, split_hex, init_val, off, len }); }
                    sp += 4;
                } else if *pm < meta.len() && meta[*pm] == COL_HMS_DELTA {
                    *pm += 1;
                    let len = get_uvar(meta, pm)? as usize;
                    let off = cur.pd; cur.pd += len;
                    for pt in 0..3u8 { cols.push(ColDesc::HmsPart { part: pt, off, len }); }
                    sp += 3;
                } else {
                    cols.push(parse_col_desc(m, meta, pm, cur)?);
                    sp += 1;
                }
            }
            Ok(ColDesc::SubSplit { delims, cols })
        }
        COL_STRUCT_SUBSPLIT => {
            if *pm >= meta.len() { return Err("Truncated struct subsplit".into()); }
            let has_out = meta[*pm] != 0; *pm += 1;
            let k = get_uvar(meta, pm)? as usize;
            let mut lits = Vec::with_capacity(k + 1);
            for _ in 0..=k {
                let ll = get_uvar(meta, pm)? as usize;
                if *pm + ll > meta.len() { return Err("Truncated struct lit".into()); }
                lits.push(meta[*pm..*pm + ll].to_vec());
                *pm += ll;
            }
            let (n_match, mask_off, mask_len, outlier_col) = if has_out {
                let nm = get_uvar(meta, pm)? as usize;
                let ml = get_uvar(meta, pm)? as usize;
                let mo = cur.pmtf; cur.pmtf += ml;
                let oc = parse_col_desc(m - nm, meta, pm, cur)?;
                (nm, mo, ml, Some(Box::new(oc)))
            } else {
                (m, 0, 0, None)
            };
            let mut cols = Vec::with_capacity(k);
            let mut sp = 0usize;
            while sp < k {
                if *pm < meta.len() && meta[*pm] == COL_HMS_FRAC_DELTA {
                    *pm += 1;
                    if *pm >= meta.len() { return Err("Truncated struct hms_frac fw".into()); }
                    let raw_fw = meta[*pm]; *pm += 1;
                    let split_hex = (raw_fw & 0x80) != 0;
                    let fw = raw_fw & 0x7F;
                    let (init_val, off, len) = if split_hex {
                        let iv = get_uvar(meta, pm)?;
                        let l = get_uvar(meta, pm)? as usize;
                        let o = cur.phx; cur.phx += l;
                        (iv, o, l)
                    } else {
                        let l = get_uvar(meta, pm)? as usize;
                        let o = cur.pd; cur.pd += l;
                        (0u64, o, l)
                    };
                    for pt in 0..4u8 { cols.push(ColDesc::HmsFracPart { part: pt, fw, split_hex, init_val, off, len }); }
                    sp += 4;
                } else if *pm < meta.len() && meta[*pm] == COL_HMS_DELTA {
                    *pm += 1;
                    let len = get_uvar(meta, pm)? as usize;
                    let off = cur.pd; cur.pd += len;
                    for pt in 0..3u8 { cols.push(ColDesc::HmsPart { part: pt, off, len }); }
                    sp += 3;
                } else {
                    cols.push(parse_col_desc(n_match, meta, pm, cur)?);
                    sp += 1;
                }
            }
            Ok(ColDesc::StructSubSplit { lits, n_match, mask_off, mask_len, outlier_col, cols })
        }
        COL_EQ_PREV => {
            let src_col = get_uvar(meta, pm)? as usize;
            if *pm >= meta.len() { return Err("Truncated eq_prev flag".into()); }
            let has_exc = meta[*pm] != 0; *pm += 1;
            if has_exc {
                let n_exc = get_uvar(meta, pm)? as usize;
                let mask_len = get_uvar(meta, pm)? as usize;
                let mask_off = cur.pmtf; cur.pmtf += mask_len;
                let ec = parse_col_desc(n_exc, meta, pm, cur)?;
                Ok(ColDesc::EqPrev { src_col, n_exc, mask_off, mask_len, exc_col: Some(Box::new(ec)) })
            } else {
                Ok(ColDesc::EqPrev { src_col, n_exc: 0, mask_off: 0, mask_len: 0, exc_col: None })
            }
        }
        _ => Err(format!("Unknown col mode {}", mode)),
    }
}

fn parse_block_meta(meta: &[u8]) -> Result<BlockMeta, String> {
    let mut pm = 0usize;
    let n_lines = get_uvar(meta, &mut pm)? as usize;
    let hdr_len = get_uvar(meta, &mut pm)? as usize;
    let n_hdr_lines = get_uvar(meta, &mut pm)? as usize;
    let mut hdr_delims = Vec::with_capacity(hdr_len);
    for _ in 0..hdr_len {
        if pm >= meta.len() { return Err("Truncated hdr delim kind".into()); }
        let kind = meta[pm]; pm += 1;
        if kind == 1 {
            hdr_delims.push(HdrDelim::SpacePad);
        } else {
            let dl = get_uvar(meta, &mut pm)? as usize;
            if pm + dl > meta.len() { return Err("Truncated hdr delim".into()); }
            hdr_delims.push(HdrDelim::Fixed(meta[pm..pm + dl].to_vec()));
            pm += dl;
        }
    }
    let n_schemas = get_uvar(meta, &mut pm)? as usize;
    let mut schemas = Vec::with_capacity(n_schemas);
    let mut schema_counts = Vec::with_capacity(n_schemas);
    for _ in 0..n_schemas {
        let m = get_uvar(meta, &mut pm)? as usize;
        schema_counts.push(m);
        let k = get_uvar(meta, &mut pm)? as usize;
        let mut delims = Vec::with_capacity(k + 1);
        for _ in 0..=k {
            let dl = get_uvar(meta, &mut pm)? as usize;
            if pm + dl > meta.len() { return Err("Truncated delim".into()); }
            delims.push(meta[pm..pm + dl].to_vec());
            pm += dl;
        }
        let mut slots = Vec::with_capacity(k);
        for _ in 0..k {
            if pm >= meta.len() { return Err("Truncated slot".into()); }
            let kind = meta[pm]; pm += 1;
            if kind == 1 { slots.push(SlotSpec::Var); }
            else {
                let wl = get_uvar(meta, &mut pm)? as usize;
                if pm + wl > meta.len() { return Err("Truncated lit".into()); }
                slots.push(SlotSpec::Lit(meta[pm..pm + wl].to_vec()));
                pm += wl;
            }
        }
        schemas.push(Schema { delims, slots });
    }

    let mut cur = StreamCursors { pd: 0, pmtf: 0, pds: 0, prl: 0, phx: 0 };
    let mut hdr_delim_cols = Vec::with_capacity(hdr_len);
    let mut hdr_cols = Vec::with_capacity(hdr_len);
    if hdr_len > 0 && n_hdr_lines > 0 {
        let mut p = 0usize;
        while p < hdr_len {
            if matches!(hdr_delims[p], HdrDelim::SpacePad) {
                hdr_delim_cols.push(Some(parse_col_desc(n_hdr_lines, meta, &mut pm, &mut cur)?));
            } else {
                hdr_delim_cols.push(None);
            }
            if pm < meta.len() && meta[pm] == COL_HMS_SYNC_INT {
                pm += 1;
                let ep_col = get_uvar(meta, &mut pm)? as usize;
                let tz_off = get_uvar(meta, &mut pm)?;
                if pm >= meta.len() { return Err("Truncated hms_sync fw".into()); }
                let fw = meta[pm]; pm += 1;
                let init_frac = get_uvar(meta, &mut pm)?;
                let len = get_uvar(meta, &mut pm)? as usize;
                let hex_off = cur.phx; cur.phx += len;
                hdr_cols.push(ColDesc::HmsSyncPart { part: 0, ep_col, tz_off, fw, init_frac, hex_off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsSyncPart { part: 1, ep_col, tz_off, fw, init_frac, hex_off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsSyncPart { part: 2, ep_col, tz_off, fw, init_frac, hex_off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsSyncPart { part: 3, ep_col, tz_off, fw, init_frac, hex_off, len });
                p += 4;
            } else if pm < meta.len() && meta[pm] == COL_HMS_FRAC_PREFIX {
                pm += 1;
                let pref_col = parse_col_desc(n_hdr_lines, meta, &mut pm, &mut cur)?;
                if pm >= meta.len() || meta[pm] != COL_HMS_FRAC_DELTA { return Err("Expected COL_HMS_FRAC_DELTA after prefix".into()); }
                pm += 1;
                if pm >= meta.len() { return Err("Truncated hdr pref hms_frac fw".into()); }
                let raw_fw = meta[pm]; pm += 1;
                let split_hex = (raw_fw & 0x80) != 0;
                let fw = raw_fw & 0x7F;
                let (init_val, off, len) = if split_hex {
                    let iv = get_uvar(meta, &mut pm)?;
                    let l = get_uvar(meta, &mut pm)? as usize;
                    let o = cur.phx; cur.phx += l;
                    (iv, o, l)
                } else {
                    let l = get_uvar(meta, &mut pm)? as usize;
                    let o = cur.pd; cur.pd += l;
                    (0u64, o, l)
                };
                let h_part = ColDesc::HmsFracPart { part: 0, fw, split_hex, init_val, off, len };
                hdr_cols.push(ColDesc::HmsFracPrefixedHour { prefix_col: Box::new(pref_col), hms: Box::new(h_part) });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsFracPart { part: 1, fw, split_hex, init_val, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsFracPart { part: 2, fw, split_hex, init_val, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsFracPart { part: 3, fw, split_hex, init_val, off, len });
                p += 4;
            } else if pm < meta.len() && meta[pm] == COL_HMS_FRAC_DELTA {
                pm += 1;
                if pm >= meta.len() { return Err("Truncated hdr hms_frac fw".into()); }
                let raw_fw = meta[pm]; pm += 1;
                let split_hex = (raw_fw & 0x80) != 0;
                let fw = raw_fw & 0x7F;
                let (init_val, off, len) = if split_hex {
                    let iv = get_uvar(meta, &mut pm)?;
                    let l = get_uvar(meta, &mut pm)? as usize;
                    let o = cur.phx; cur.phx += l;
                    (iv, o, l)
                } else {
                    let l = get_uvar(meta, &mut pm)? as usize;
                    let o = cur.pd; cur.pd += l;
                    (0u64, o, l)
                };
                hdr_cols.push(ColDesc::HmsFracPart { part: 0, fw, split_hex, init_val, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsFracPart { part: 1, fw, split_hex, init_val, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsFracPart { part: 2, fw, split_hex, init_val, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsFracPart { part: 3, fw, split_hex, init_val, off, len });
                p += 4;
            } else if pm < meta.len() && meta[pm] == COL_HMS_DELTA {
                pm += 1;
                let len = get_uvar(meta, &mut pm)? as usize;
                let off = cur.pd; cur.pd += len;
                hdr_cols.push(ColDesc::HmsPart { part: 0, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsPart { part: 1, off, len });
                hdr_delim_cols.push(None);
                hdr_cols.push(ColDesc::HmsPart { part: 2, off, len });
                p += 3;
            } else {
                hdr_cols.push(parse_col_desc(n_hdr_lines, meta, &mut pm, &mut cur)?);
                p += 1;
            }
        }
    }
    let n_pools = get_uvar(meta, &mut pm)? as usize;
    let mut pools = Vec::with_capacity(n_pools);
    for _ in 0..n_pools {
        if pm >= meta.len() { return Err("Truncated pool hdr".into()); }
        let has_sess = meta[pm] != 0; pm += 1;
        let session_col = if has_sess { Some(get_uvar(meta, &mut pm)? as usize) } else { None };
        let u = get_uvar(meta, &mut pm)? as usize;
        if pm >= meta.len() { return Err("Truncated pool kind".into()); }
        let raw_kind = meta[pm]; pm += 1;
        let rel_age = (raw_kind & 0x80) != 0;
        let kind = raw_kind & 0x7F;
        let dict_kind = if kind == 1 {
            let w = get_uvar(meta, &mut pm)? as usize;
            let hex_off = cur.phx; cur.phx += u * (w / 2);
            PoolDictKind::Hex { w, hex_off }
        } else if kind == 2 {
            let hex_off = cur.phx; cur.phx += u * 4;
            PoolDictKind::Ipv4 { hex_off }
        } else if kind == 3 {
            let pl = get_uvar(meta, &mut pm)? as usize;
            if pm + pl > meta.len() { return Err("Truncated pool pi64 prefix".into()); }
            let prefix = meta[pm..pm + pl].to_vec(); pm += pl;
            let hex_off = cur.phx; cur.phx += u * 8;
            PoolDictKind::PrefixI64 { prefix, hex_off }
        } else {
            let rl_len = get_uvar(meta, &mut pm)? as usize;
            let ds_len = get_uvar(meta, &mut pm)? as usize;
            let rl_off = cur.prl; cur.prl += rl_len;
            let ds_off = cur.pds; cur.pds += ds_len;
            PoolDictKind::Str { rl_off, ds_off, ds_len }
        };
        let flags_len = get_uvar(meta, &mut pm)? as usize;
        let mtf_len = get_uvar(meta, &mut pm)? as usize;
        let flags_off = cur.pmtf; cur.pmtf += flags_len;
        let mtf_off = cur.pmtf; cur.pmtf += mtf_len;
        pools.push(PoolDesc { session_col, rel_age, u, dict_kind, flags_off, flags_len, mtf_off, mtf_len });
    }

    let mut schema_cols = Vec::with_capacity(n_schemas);
    for sidx in 0..n_schemas {
        let m = schema_counts[sidx];
        let n_vars = schemas[sidx].slots.iter().filter(|s| matches!(s, SlotSpec::Var)).count();
        let mut cols = Vec::with_capacity(n_vars);
        for _ in 0..n_vars {
            cols.push(parse_col_desc(m, meta, &mut pm, &mut cur)?);
        }
        schema_cols.push(cols);
    }
    Ok(BlockMeta { n_lines, hdr_len, n_hdr_lines, hdr_delims, hdr_delim_cols, schemas, schema_counts, hdr_cols, pools, schema_cols })
}

fn decode_mtf_ids(m: usize, mtf_slice: &[u8], rel_age_mode: bool) -> Result<Vec<usize>, String> {
    let mut out = Vec::with_capacity(m);
    let mut p = 0usize;
    let mut reg: [usize; MTF_REG_SIZE] = [usize::MAX; MTF_REG_SIZE];
    let mut reg_len = 0usize;
    let mut next_new = 0usize;
    for _ in 0..m {
        let code = get_uvar(mtf_slice, &mut p)? as usize;
        let id = if code == 0 {
            let nid = next_new; next_new += 1;
            let lim = reg_len.min(MTF_REG_SIZE - 1);
            for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
            reg[0] = nid;
            if reg_len < MTF_REG_SIZE { reg_len += 1; }
            nid
        } else if code <= MTF_REG_SIZE {
            let pos = code - 1;
            let eid = reg[pos];
            for j in (1..=pos).rev() { reg[j] = reg[j - 1]; }
            reg[0] = eid;
            eid
        } else {
            let v = code - (1 + MTF_REG_SIZE);
            let eid = if rel_age_mode {
                if v >= next_new { return Err("Bad rel_age in decode_mtf_ids".into()); }
                next_new - 1 - v
            } else { v };
            let lim = reg_len.min(MTF_REG_SIZE - 1);
            for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
            reg[0] = eid;
            if reg_len < MTF_REG_SIZE { reg_len += 1; }
            eid
        };
        out.push(id);
    }
    Ok(out)
}

fn decode_pool_dict(pool: &PoolDesc, dict_strs: &[u8], raw_lens: &[u8], hex: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const HEX_CH: &[u8; 16] = b"0123456789abcdef";
    let u = pool.u;
    match pool.dict_kind {
        PoolDictKind::Hex { w, hex_off } => {
            let nb = w / 2;
            let mut phx = hex_off;
            let mut dict = Vec::with_capacity(u);
            for _ in 0..u {
                if phx + nb > hex.len() { return Err("Truncated pool hex dict".into()); }
                let mut s = Vec::with_capacity(w);
                for &b in &hex[phx..phx + nb] { s.push(HEX_CH[(b >> 4) as usize]); s.push(HEX_CH[(b & 15) as usize]); }
                phx += nb; dict.push(s);
            }
            Ok(dict)
        }
        PoolDictKind::Ipv4 { hex_off } => {
            if hex_off + u * 4 > hex.len() { return Err("Truncated pool ipv4 dict".into()); }
            let mut dict = Vec::with_capacity(u);
            for i in 0..u {
                dict.push(format!("{}.{}.{}.{}", hex[hex_off + i], hex[hex_off + u + i], hex[hex_off + 2 * u + i], hex[hex_off + 3 * u + i]).into_bytes());
            }
            Ok(dict)
        }
        PoolDictKind::PrefixI64 { ref prefix, hex_off } => {
            if hex_off + u * 8 > hex.len() { return Err("Truncated pool pi64 dict".into()); }
            let mut dict = Vec::with_capacity(u);
            for i in 0..u {
                let mut v = 0u64;
                for bi in 0..8 { v |= (hex[hex_off + bi * u + i] as u64) << (bi * 8); }
                let mut s = Vec::with_capacity(prefix.len() + 20);
                s.extend_from_slice(prefix);
                s.extend_from_slice((v as i64).to_string().as_bytes());
                dict.push(s);
            }
            Ok(dict)
        }
        PoolDictKind::Str { rl_off, ds_off, .. } => {
            let mut prl = rl_off; let mut pds = ds_off;
            let mut dict = Vec::with_capacity(u);
            for _ in 0..u {
                let l = get_uvar(raw_lens, &mut prl)? as usize;
                if pds + l > dict_strs.len() { return Err("Truncated pool str dict".into()); }
                dict.push(dict_strs[pds..pds + l].to_vec());
                pds += l;
            }
            Ok(dict)
        }
    }
}

#[inline(always)]
fn decode_one_mtf_id(
    mtf_slice: &[u8], pm: &mut usize,
    reg: &mut [usize; MTF_REG_SIZE], reg_len: &mut usize, next_new: &mut usize,
    rel_age_mode: bool,
) -> Result<usize, String> {
    let code = get_uvar(mtf_slice, pm)? as usize;
    let id = if code == 0 {
        let nid = *next_new; *next_new += 1;
        let lim = (*reg_len).min(MTF_REG_SIZE - 1);
        for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
        reg[0] = nid;
        if *reg_len < MTF_REG_SIZE { *reg_len += 1; }
        nid
    } else if code <= MTF_REG_SIZE {
        let pos = code - 1;
        let eid = reg[pos];
        for j in (1..=pos).rev() { reg[j] = reg[j - 1]; }
        reg[0] = eid;
        eid
    } else {
        let v = code - (1 + MTF_REG_SIZE);
        let eid = if rel_age_mode {
            if v >= *next_new { return Err("Bad rel_age in decode_one_mtf_id".into()); }
            *next_new - 1 - v
        } else { v };
        let lim = (*reg_len).min(MTF_REG_SIZE - 1);
        for j in (1..=lim).rev() { reg[j] = reg[j - 1]; }
        reg[0] = eid;
        if *reg_len < MTF_REG_SIZE { *reg_len += 1; }
        eid
    };
    Ok(id)
}

fn decode_shared_pool(
    pool_id: usize,
    bm: &BlockMeta,
    line_codes: &[usize],
    hdr_cols: &[Vec<Vec<u8>>],
    mtf: &[u8], dict_strs: &[u8], raw_lens: &[u8], hex: &[u8],
) -> Result<HashMap<(usize, usize), (Vec<Vec<u8>>, usize, Vec<u32>)>, String> {
    let pool = &bm.pools[pool_id];
    let dict = decode_pool_dict(pool, dict_strs, raw_lens, hex)?;
    let n_u = dict.len();
    let mut per_schema: Vec<Vec<usize>> = vec![Vec::new(); bm.schemas.len()];
    let mut out_map: HashMap<(usize, usize), (Vec<Vec<u8>>, usize, Vec<u32>)> = HashMap::new();
    for (sidx, descs) in bm.schema_cols.iter().enumerate() {
        for (vcol, d) in descs.iter().enumerate() {
            if let ColDesc::SharedPool { pool_id: pid } = *d {
                if pid == pool_id {
                    per_schema[sidx].push(vcol);
                    let m = bm.schema_counts[sidx];
                    out_map.insert((sidx, vcol), (Vec::with_capacity(m), n_u, Vec::with_capacity(m)));
                }
            }
        }
    }
    let flags_slice = &mtf[pool.flags_off..pool.flags_off + pool.flags_len];
    let mtf_slice = &mtf[pool.mtf_off..pool.mtf_off + pool.mtf_len];
    let mut pf = 0usize;
    let mut pm = 0usize;
    let mut reg = [usize::MAX; MTF_REG_SIZE];
    let mut reg_len = 0usize;
    let mut next_new = 0usize;
    let mut sess_last: HashMap<&[u8], (usize, usize)> = HashMap::with_capacity(256);
    let mut hdr_occ = 0usize;

    for (li, &code) in line_codes.iter().enumerate() {
        let hh = (code & 1) != 0;
        let cur_hdr_occ = hdr_occ;
        if hh { hdr_occ += 1; }
        let sid = code >> 1;
        if sid == 0 { continue; }
        let sidx = sid - 1;
        if per_schema[sidx].is_empty() { continue; }
        let skey: Option<&[u8]> = if let Some(hk) = pool.session_col {
            if hh { Some(hdr_cols[hk][cur_hdr_occ].as_slice()) } else { None }
        } else { None };
        for &vcol in &per_schema[sidx] {
            let mut hit_id = None;
            if let Some(sk) = skey {
                if let Some(&(last_id, last_li)) = sess_last.get(sk) {
                    if li - last_li <= SESSION_WIN_LINES {
                        let f = get_packed_flag(flags_slice, pf)?; pf += 1;
                        if f == 0 {
                            hit_id = Some(last_id);
                            sess_last.insert(sk, (last_id, li));
                        }
                    }
                }
            }
            let id = if let Some(hid) = hit_id {
                hid
            } else {
                let eid = decode_one_mtf_id(mtf_slice, &mut pm, &mut reg, &mut reg_len, &mut next_new, pool.rel_age)?;
                if let Some(sk) = skey { sess_last.insert(sk, (eid, li)); }
                eid
            };
            if id >= dict.len() { return Err("Bad pool dict id".into()); }
            let entry = out_map.get_mut(&(sidx, vcol)).unwrap();
            entry.0.push(dict[id].clone());
            entry.2.push(id as u32);
        }
    }
    Ok(out_map)
}

fn decode_dict_entries(desc: &ColDesc, dict_strs: &[u8], raw_lens: &[u8], hex: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const HEX_CH: &[u8; 16] = b"0123456789abcdef";
    match desc {
        ColDesc::DictMtfHex { u, w, hex_off, .. } | ColDesc::DictKeyedHex { u, w, hex_off, .. } => {
            let u = *u; let w = *w; let nb = w / 2;
            let mut phx = *hex_off;
            let mut dict = Vec::with_capacity(u);
            for _ in 0..u {
                if phx + nb > hex.len() { return Err("Truncated hex dict".into()); }
                let mut s = Vec::with_capacity(w);
                for &b in &hex[phx..phx + nb] { s.push(HEX_CH[(b >> 4) as usize]); s.push(HEX_CH[(b & 15) as usize]); }
                phx += nb; dict.push(s);
            }
            Ok(dict)
        }
        ColDesc::DictMtfIpv4 { u, hex_off, .. } | ColDesc::DictKeyedIpv4 { u, hex_off, .. } => {
            let u = *u; let hex_off = *hex_off;
            if hex_off + u * 4 > hex.len() { return Err("Truncated ipv4 dict".into()); }
            let mut dict = Vec::with_capacity(u);
            for i in 0..u {
                let a = hex[hex_off + i];
                let b = hex[hex_off + u + i];
                let c = hex[hex_off + 2 * u + i];
                let d = hex[hex_off + 3 * u + i];
                dict.push(format!("{}.{}.{}.{}", a, b, c, d).into_bytes());
            }
            Ok(dict)
        }
        ColDesc::DictMtfPrefixI64 { u, prefix, hex_off, .. } | ColDesc::DictKeyedPrefixI64 { u, prefix, hex_off, .. } => {
            let u = *u; let hex_off = *hex_off;
            if hex_off + u * 8 > hex.len() { return Err("Truncated pi64 dict".into()); }
            let mut dict = Vec::with_capacity(u);
            for i in 0..u {
                let mut v = 0u64;
                for bi in 0..8 { v |= (hex[hex_off + bi * u + i] as u64) << (bi * 8); }
                let mut s = Vec::with_capacity(prefix.len() + 20);
                s.extend_from_slice(prefix);
                s.extend_from_slice((v as i64).to_string().as_bytes());
                dict.push(s);
            }
            Ok(dict)
        }
        ColDesc::DictMtfStr { u, rl_off, ds_off, .. } | ColDesc::DictKeyedStr { u, rl_off, ds_off, .. } => {
            let u = *u; let mut prl = *rl_off; let mut pds = *ds_off;
            let mut dict = Vec::with_capacity(u);
            for _ in 0..u {
                let l = get_uvar(raw_lens, &mut prl)? as usize;
                if pds + l > dict_strs.len() { return Err("Truncated dict str".into()); }
                dict.push(dict_strs[pds..pds + l].to_vec());
                pds += l;
            }
            Ok(dict)
        }
        _ => Err("Not a dict column".into()),
    }
}

fn decode_col_from_desc(
    m: usize, desc: &ColDesc,
    deltas: &[u8], mtf: &[u8], dict_strs: &[u8], raw_lens: &[u8], hex: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    let (v, _) = decode_col_with_keys(m, desc, &[], &[], deltas, mtf, dict_strs, raw_lens, hex)?;
    Ok(v)
}

fn build_canonical_keys(col: &[Vec<u8>]) -> Option<(usize, Vec<u32>)> {
    let m = col.len();
    let max_u = m / 2;
    if max_u < 2 { return None; }
    let mut umap: HashMap<&[u8], u32> = HashMap::with_capacity(64);
    let mut rids = Vec::with_capacity(m);
    for v in col {
        if let Some(&id) = umap.get(v.as_slice()) {
            rids.push(id);
        } else {
            let nid = umap.len();
            if nid > max_u { return None; }
            umap.insert(v.as_slice(), nid as u32);
            rids.push(nid as u32);
        }
    }
    let nu = umap.len();
    if nu >= 2 && nu <= max_u { Some((nu, rids)) } else { None }
}

fn decode_col_with_keys(
    m: usize, desc: &ColDesc,
    prev_key_ids: &[Option<(usize, Vec<u32>)>],
    prev_cols: &[Vec<Vec<u8>>],
    deltas: &[u8], mtf: &[u8], dict_strs: &[u8], raw_lens: &[u8], hex: &[u8],
) -> Result<(Vec<Vec<u8>>, Option<(usize, Vec<u32>)>), String> {
    const HEX_CH: &[u8; 16] = b"0123456789abcdef";
    let mut col = Vec::with_capacity(m);
    let mut out_keys: Option<(usize, Vec<u32>)> = None;
    match desc {
        ColDesc::Const(val) => {
            for _ in 0..m { col.push(val.clone()); }
        }
        ColDesc::IntDelta { fw, off, len } => {
            let slice = &deltas[*off..*off + *len];
            let mut pd = 0usize;
            let mut cur = get_uvar(slice, &mut pd)?;
            let fw_u = *fw as usize;
            for i in 0..m {
                if i > 0 {
                    let z = get_uvar(slice, &mut pd)?;
                    cur = (cur as i64).wrapping_add(zigzag_dec(z)) as u64;
                }
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::IntMtfDelta { fw, mtf_off, mtf_len, del_off, del_len } => {
            let mslice = &mtf[*mtf_off..*mtf_off + *mtf_len];
            let dslice = &deltas[*del_off..*del_off + *del_len];
            let mut pd = 0usize;
            let mut ireg = [0u64; 16];
            let mut rlen = 0usize;
            let mut last_new = 0u64;
            let mut has_new = false;
            let fw_u = *fw as usize;
            for &tag in mslice.iter().take(m) {
                let cur = if tag < 16 {
                    let pos = tag as usize;
                    let v = ireg[pos];
                    for j in (1..=pos).rev() { ireg[j] = ireg[j - 1]; }
                    ireg[0] = v;
                    v
                } else {
                    let v = if !has_new {
                        has_new = true;
                        get_uvar(dslice, &mut pd)?
                    } else {
                        let z = get_uvar(dslice, &mut pd)?;
                        (last_new as i64).wrapping_add(zigzag_dec(z)) as u64
                    };
                    last_new = v;
                    let lim = rlen.min(15);
                    for j in (1..=lim).rev() { ireg[j] = ireg[j - 1]; }
                    ireg[0] = v;
                    if rlen < 16 { rlen += 1; }
                    v
                };
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::HmsPart { part, off, len } => {
            let slice = &deltas[*off..*off + *len];
            let mut pd = 0usize;
            let mut cur = get_uvar(slice, &mut pd)? as i64;
            for i in 0..m {
                if i > 0 {
                    let z = get_uvar(slice, &mut pd)?;
                    cur = (cur + zigzag_dec(z)).rem_euclid(86400);
                }
                let v = match *part {
                    0 => cur / 3600,
                    1 => (cur % 3600) / 60,
                    _ => cur % 60,
                };
                col.push(vec![b'0' + (v / 10) as u8, b'0' + (v % 10) as u8]);
            }
        }
        ColDesc::HmsFracPart { part, fw, split_hex, init_val, off, len } => {
            let unpadded = *fw == 0;
            let scale = if unpadded { 1000i64 } else { 10i64.pow(*fw as u32) };
            let day_mod = 86400i64 * scale;
            let fw_u = *fw as usize;
            let push_part = |col: &mut Vec<Vec<u8>>, cur: i64| {
                if *part == 3 {
                    let frac = (cur % scale) as u64;
                    if unpadded { col.push(frac.to_string().into_bytes()); }
                    else { col.push(format!("{:0width$}", frac, width = fw_u).into_bytes()); }
                } else {
                    let secs = cur / scale;
                    let v = match *part {
                        0 => secs / 3600,
                        1 => (secs % 3600) / 60,
                        _ => secs % 60,
                    };
                    if unpadded { col.push(v.to_string().into_bytes()); }
                    else { col.push(vec![b'0' + (v / 10) as u8, b'0' + (v % 10) as u8]); }
                }
            };
            if *split_hex {
                let slice = &hex[*off..*off + *len];
                let nm1 = m.saturating_sub(1);
                let mut cur = *init_val as i64;
                for i in 0..m {
                    if i > 0 {
                        let k = i - 1;
                        let u = ((slice[k] as u32) << 24)
                            | ((slice[nm1 + k] as u32) << 16)
                            | ((slice[2 * nm1 + k] as u32) << 8)
                            | (slice[3 * nm1 + k] as u32);
                        cur = (cur + (u as i32) as i64).rem_euclid(day_mod);
                    }
                    push_part(&mut col, cur);
                }
            } else {
                let slice = &deltas[*off..*off + *len];
                let mut pd = 0usize;
                let mut cur = get_uvar(slice, &mut pd)? as i64;
                for i in 0..m {
                    if i > 0 {
                        let z = get_uvar(slice, &mut pd)?;
                        cur = (cur + zigzag_dec(z)).rem_euclid(day_mod);
                    }
                    push_part(&mut col, cur);
                }
            }
        }
        ColDesc::HmsFracPrefixedHour { prefix_col, hms } => {
            let (pvals, _) = decode_col_with_keys(m, prefix_col, &[], &[], deltas, mtf, dict_strs, raw_lens, hex)?;
            let (hvals, _) = decode_col_with_keys(m, hms, &[], &[], deltas, mtf, dict_strs, raw_lens, hex)?;
            for i in 0..m {
                let mut s = Vec::with_capacity(pvals[i].len() + hvals[i].len());
                s.extend_from_slice(&pvals[i]);
                s.extend_from_slice(&hvals[i]);
                col.push(s);
            }
        }
        ColDesc::HmsSyncPart { part, ep_col, tz_off, fw, init_frac, hex_off, len } => {
            if *part < 3 {
                let ep_vals = prev_cols.get(*ep_col).ok_or_else(|| "Missing ep_col for HmsSyncPart".to_string())?;
                for i in 0..m {
                    let mut ep = 0u64;
                    for &b in &ep_vals[i] { ep = ep * 10 + (b - b'0') as u64; }
                    let secs = (ep + *tz_off) % 86400;
                    let v = match *part {
                        0 => secs / 3600,
                        1 => (secs % 3600) / 60,
                        _ => secs % 60,
                    };
                    col.push(vec![b'0' + (v / 10) as u8, b'0' + (v % 10) as u8]);
                }
            } else {
                let fw_u = *fw as usize;
                let scale = 10u64.pow(fw_u as u32);
                let n_planes = if fw_u <= 4 { 2usize } else { 3usize };
                let slice = &hex[*hex_off..*hex_off + *len];
                let nm1 = m.saturating_sub(1);
                let mut cur = *init_frac;
                for i in 0..m {
                    if i > 0 {
                        let k = i - 1;
                        let mut d = 0u64;
                        for pl in 0..n_planes {
                            d = (d << 8) | (slice[pl * nm1 + k] as u64);
                        }
                        cur = (cur + d) % scale;
                    }
                    col.push(format!("{:0width$}", cur, width = fw_u).into_bytes());
                }
            }
        }
        ColDesc::EqPrev { src_col, n_exc, mask_off, mask_len, exc_col } => {
            let src = prev_cols.get(*src_col).ok_or_else(|| "Missing src_col for EqPrev".to_string())?;
            if let Some(ec) = exc_col {
                let (ev, _) = decode_col_with_keys(*n_exc, ec, &[], &[], deltas, mtf, dict_strs, raw_lens, hex)?;
                let mslice = &mtf[*mask_off..*mask_off + *mask_len];
                let mut ei = 0usize;
                for i in 0..m {
                    if get_packed_flag(mslice, i)? != 0 {
                        col.push(ev[ei].clone());
                        ei += 1;
                    } else {
                        col.push(src[i].clone());
                    }
                }
            } else {
                for i in 0..m { col.push(src[i].clone()); }
            }
        }
        ColDesc::SubSplit { delims, cols } => {
            let k = cols.len();
            let mut sub_vals: Vec<Vec<Vec<u8>>> = Vec::with_capacity(k);
            let mut sub_keys: Vec<Option<(usize, Vec<u32>)>> = Vec::with_capacity(k);
            for sc in cols {
                let (sv, sk) = decode_col_with_keys(m, sc, &sub_keys, &sub_vals, deltas, mtf, dict_strs, raw_lens, hex)?;
                sub_vals.push(sv);
                sub_keys.push(sk);
            }
            for i in 0..m {
                let mut s = Vec::with_capacity(32);
                for j in 0..k {
                    s.extend_from_slice(&delims[j]);
                    s.extend_from_slice(&sub_vals[j][i]);
                }
                s.extend_from_slice(&delims[k]);
                col.push(s);
            }
        }
        ColDesc::StructSubSplit { lits, n_match, mask_off, mask_len, outlier_col, cols } => {
            let k = cols.len();
            let mut sub_vals: Vec<Vec<Vec<u8>>> = Vec::with_capacity(k);
            for sc in cols {
                let (sv, _) = decode_col_with_keys(*n_match, sc, &[], &[], deltas, mtf, dict_strs, raw_lens, hex)?;
                sub_vals.push(sv);
            }
            if let Some(ocol) = outlier_col {
                let n_out = m - *n_match;
                let (out_vals, _) = decode_col_with_keys(n_out, ocol, &[], &[], deltas, mtf, dict_strs, raw_lens, hex)?;
                let mask_slice = &mtf[*mask_off..*mask_off + *mask_len];
                let mut mi = 0usize;
                let mut oi = 0usize;
                for i in 0..m {
                    let bit = get_packed_flag(mask_slice, i)?;
                    if bit != 0 {
                        let mut s = Vec::with_capacity(32);
                        for j in 0..k {
                            s.extend_from_slice(&lits[j]);
                            s.extend_from_slice(&sub_vals[j][mi]);
                        }
                        s.extend_from_slice(&lits[k]);
                        col.push(s);
                        mi += 1;
                    } else {
                        col.push(out_vals[oi].clone());
                        oi += 1;
                    }
                }
            } else {
                for i in 0..m {
                    let mut s = Vec::with_capacity(32);
                    for j in 0..k {
                        s.extend_from_slice(&lits[j]);
                        s.extend_from_slice(&sub_vals[j][i]);
                    }
                    s.extend_from_slice(&lits[k]);
                    col.push(s);
                }
            }
            // Populate canonical first-appearance key_ids so downstream COL_DICT_KEYED / COL_INT_KEYED_DELTA can key on this column
            let mut umap: HashMap<&[u8], u32> = HashMap::with_capacity(64);
            let mut rids = Vec::with_capacity(m);
            let mut too_big = false;
            for v in &col {
                if let Some(&id) = umap.get(v.as_slice()) {
                    rids.push(id);
                } else {
                    let nid = umap.len();
                    if nid > m / 2 { too_big = true; break; }
                    umap.insert(v.as_slice(), nid as u32);
                    rids.push(nid as u32);
                }
            }
            if !too_big && umap.len() >= 2 {
                out_keys = Some((umap.len(), rids));
            }
        }
        ColDesc::IntU8 { fw, hex_off, len } => {
            let slice = &hex[*hex_off..*hex_off + *len];
            let fw_u = *fw as usize;
            for &b in slice.iter().take(m) {
                let cur = b as u64;
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::IntU16Split { fw, hex_off, len } => {
            let slice = &hex[*hex_off..*hex_off + *len];
            let fw_u = *fw as usize;
            for i in 0..m {
                let cur = ((slice[i] as u64) << 8) | (slice[m + i] as u64);
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::IntD16Split { fw, hex_off, len } => {
            let slice = &hex[*hex_off..*hex_off + *len];
            let fw_u = *fw as usize;
            let mut cur = ((slice[0] as u64) << 8) | (slice[m] as u64);
            for i in 0..m {
                if i > 0 {
                    let d = ((slice[i] as u64) << 8) | (slice[m + i] as u64);
                    cur = cur.wrapping_add(d) & 0xFFFF;
                }
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::IntD32Split { fw, init_val, hex_off, len } => {
            let slice = &hex[*hex_off..*hex_off + *len];
            let nm1 = m.saturating_sub(1);
            let fw_u = *fw as usize;
            let mut cur = *init_val;
            for i in 0..m {
                if i > 0 {
                    let k = i - 1;
                    let u = ((slice[k] as u32) << 24)
                        | ((slice[nm1 + k] as u32) << 16)
                        | ((slice[2 * nm1 + k] as u32) << 8)
                        | (slice[3 * nm1 + k] as u32);
                    cur = (cur as i64).wrapping_add((u as i32) as i64) as u64;
                }
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::IntKeyedD16Split { fw, key_col, hex_off, len } => {
            let (n_keys, key_ids) = prev_key_ids.get(*key_col).and_then(|o| o.as_ref())
                .ok_or_else(|| format!("Missing key col {} for IntKeyedD16Split", key_col))?;
            let slice = &hex[*hex_off..*hex_off + *len];
            let mut last_val = vec![0u64; *n_keys];
            let mut seen = vec![false; *n_keys];
            let mut prev_any = 0u64;
            let fw_u = *fw as usize;
            for i in 0..m {
                let kid = key_ids[i] as usize;
                let w = ((slice[i] as u64) << 8) | (slice[m + i] as u64);
                let cur = if i == 0 {
                    w
                } else {
                    let pred = if seen[kid] { last_val[kid] } else { prev_any };
                    pred.wrapping_add(w) & 0xFFFF
                };
                last_val[kid] = cur;
                seen[kid] = true;
                prev_any = cur;
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::IntKeyedDelta { fw, wrap16, key_col, off, len } => {
            let (n_keys, key_ids) = prev_key_ids.get(*key_col).and_then(|o| o.as_ref())
                .ok_or_else(|| format!("Missing key col {} for IntKeyedDelta", key_col))?;
            let slice = &deltas[*off..*off + *len];
            let mut pd = 0usize;
            let mut last_val = vec![0u64; *n_keys];
            let mut seen = vec![false; *n_keys];
            let mut prev_any = 0u64;
            let fw_u = *fw as usize;
            for i in 0..m {
                let kid = key_ids[i] as usize;
                let cur = if i == 0 {
                    get_uvar(slice, &mut pd)?
                } else {
                    let pred = if seen[kid] { last_val[kid] } else { prev_any };
                    let d = zigzag_dec(get_uvar(slice, &mut pd)?);
                    if *wrap16 { ((pred as i64).wrapping_add(d) & 0xFFFF) as u64 }
                    else { (pred as i64).wrapping_add(d) as u64 }
                };
                last_val[kid] = cur;
                seen[kid] = true;
                prev_any = cur;
                if fw_u > 0 { col.push(format!("{:0width$}", cur, width = fw_u).into_bytes()); }
                else { col.push(cur.to_string().into_bytes()); }
            }
        }
        ColDesc::DictMtfHex { rel_age, mtf_off, mtf_len, .. }
        | ColDesc::DictMtfIpv4 { rel_age, mtf_off, mtf_len, .. }
        | ColDesc::DictMtfPrefixI64 { rel_age, mtf_off, mtf_len, .. }
        | ColDesc::DictMtfStr { rel_age, mtf_off, mtf_len, .. } => {
            let dict = decode_dict_entries(desc, dict_strs, raw_lens, hex)?;
            let ids = decode_mtf_ids(m, &mtf[*mtf_off..*mtf_off + *mtf_len], *rel_age)?;
            let mut rids = Vec::with_capacity(m);
            for id in ids {
                if id >= dict.len() { return Err("Bad MTF dict id".into()); }
                col.push(dict[id].clone());
                rids.push(id as u32);
            }
            out_keys = Some((dict.len(), rids));
        }
        ColDesc::DictKeyedHex { key_col, flags_off, flags_len, mtf_off, mtf_len, .. }
        | ColDesc::DictKeyedIpv4 { key_col, flags_off, flags_len, mtf_off, mtf_len, .. }
        | ColDesc::DictKeyedPrefixI64 { key_col, flags_off, flags_len, mtf_off, mtf_len, .. }
        | ColDesc::DictKeyedStr { key_col, flags_off, flags_len, mtf_off, mtf_len, .. } => {
            let (n_keys, key_ids) = prev_key_ids.get(*key_col).and_then(|o| o.as_ref())
                .ok_or_else(|| format!("Missing key col {} for DictKeyed", key_col))?;
            let dict = decode_dict_entries(desc, dict_strs, raw_lens, hex)?;
            let flags = &mtf[*flags_off..*flags_off + *flags_len];
            let mtf_slice = &mtf[*mtf_off..*mtf_off + *mtf_len];
            let mut pf = 0usize;
            let mut pm = 0usize;
            let mut reg = [usize::MAX; MTF_REG_SIZE];
            let mut reg_len = 0usize;
            let mut next_new = 0usize;
            let mut last_for_k = vec![u32::MAX; *n_keys];
            let mut rids = Vec::with_capacity(m);
            for i in 0..m {
                let kid = key_ids[i] as usize;
                let id = if last_for_k[kid] != u32::MAX {
                    let f = get_packed_flag(flags, pf)?; pf += 1;
                    if f == 0 {
                        last_for_k[kid] as usize
                    } else {
                        let eid = decode_one_mtf_id(mtf_slice, &mut pm, &mut reg, &mut reg_len, &mut next_new, false)?;
                        last_for_k[kid] = eid as u32;
                        eid
                    }
                } else {
                    let eid = decode_one_mtf_id(mtf_slice, &mut pm, &mut reg, &mut reg_len, &mut next_new, false)?;
                    last_for_k[kid] = eid as u32;
                    eid
                };
                if id >= dict.len() { return Err("Bad DictKeyed id".into()); }
                col.push(dict[id].clone());
                rids.push(id as u32);
            }
            out_keys = Some((dict.len(), rids));
        }
        ColDesc::SharedPool { .. } => {
            return Err("SharedPool must be pre-decoded".into());
        }
        ColDesc::HexRaw { w, hex_off } => {
            let nb = *w / 2;
            let mut phx = *hex_off;
            for _ in 0..m {
                if phx + nb > hex.len() { return Err("Truncated hex raw".into()); }
                let mut s = Vec::with_capacity(*w);
                for &b in &hex[phx..phx + nb] { s.push(HEX_CH[(b >> 4) as usize]); s.push(HEX_CH[(b & 15) as usize]); }
                phx += nb; col.push(s);
            }
        }
        ColDesc::RawStr { rl_off, ds_off, .. } => {
            let mut prl = *rl_off; let mut pds = *ds_off;
            for _ in 0..m {
                let l = get_uvar(raw_lens, &mut prl)? as usize;
                if pds + l > dict_strs.len() { return Err("Truncated raw str".into()); }
                col.push(dict_strs[pds..pds + l].to_vec());
                pds += l;
            }
        }
    }
    if out_keys.is_none() && matches!(
        desc,
        ColDesc::IntDelta { .. }
            | ColDesc::IntMtfDelta { .. }
            | ColDesc::IntU8 { .. }
            | ColDesc::IntU16Split { .. }
            | ColDesc::IntD16Split { .. }
            | ColDesc::IntD32Split { .. }
            | ColDesc::IntKeyedDelta { .. }
            | ColDesc::IntKeyedD16Split { .. }
    ) {
        out_keys = build_canonical_keys(&col);
    }
    Ok((col, out_keys))
}

fn decompress_block_bytes(blk: &[u8], expected_raw: usize) -> Result<Vec<u8>, String> {
    if blk.is_empty() { return Err("Empty block".into()); }
    if blk[0] == BLK_MODE_RAW_LZ { return lz_decompress(&blk[1..], expected_raw); }
    if blk[0] == BLK_MODE_JSON { return decompress_json_block(&blk[1..], expected_raw); }
    let slices = read_block_stream_slices(&blk[1..])?;
    let ds = DecodedStreams {
        meta: lz_decompress(slices[0].1, slices[0].0)?,
        schema_ids: lz_decompress(slices[1].1, slices[1].0)?,
        deltas: lz_decompress(slices[2].1, slices[2].0)?,
        mtf: lz_decompress(slices[3].1, slices[3].0)?,
        dict_strs: lz_decompress(slices[4].1, slices[4].0)?,
        raw_lens: lz_decompress(slices[5].1, slices[5].0)?,
        hex: lz_decompress(slices[6].1, slices[6].0)?,
        raw_lines: lz_decompress(slices[7].1, slices[7].0)?,
    };
    let bm = parse_block_meta(&ds.meta)?;

    let mut psid = 0usize;
    let mut line_codes = Vec::with_capacity(bm.n_lines);
    for _ in 0..bm.n_lines {
        line_codes.push(get_uvar(&ds.schema_ids, &mut psid)? as usize);
    }

    let mut hdr_delim_vals: Vec<Option<Vec<Vec<u8>>>> = Vec::with_capacity(bm.hdr_len);
    for opt_d in &bm.hdr_delim_cols {
        if let Some(desc) = opt_d {
            hdr_delim_vals.push(Some(decode_col_from_desc(bm.n_hdr_lines, desc, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?));
        } else {
            hdr_delim_vals.push(None);
        }
    }
    let mut hdr_cols = Vec::with_capacity(bm.hdr_len);
    let mut hdr_key_ids: Vec<Option<(usize, Vec<u32>)>> = Vec::with_capacity(bm.hdr_len);
    for desc in &bm.hdr_cols {
        let (vals, kids) = decode_col_with_keys(bm.n_hdr_lines, desc, &hdr_key_ids, &hdr_cols, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
        hdr_cols.push(vals);
        hdr_key_ids.push(kids);
    }
    // Pre-decode all Cross-Schema Shared Entity Pools in exact chronological line order
    let mut pool_decoded: HashMap<(usize, usize), (Vec<Vec<u8>>, usize, Vec<u32>)> = HashMap::new();
    for pid in 0..bm.pools.len() {
        let pm = decode_shared_pool(pid, &bm, &line_codes, &hdr_cols, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
        for (k, v) in pm { pool_decoded.insert(k, v); }
    }
    let mut schema_cols = Vec::with_capacity(bm.schemas.len());
    for (sidx, descs) in bm.schema_cols.iter().enumerate() {
        let m = bm.schema_counts[sidx];
        let mut cols = Vec::with_capacity(descs.len());
        let mut key_ids_list: Vec<Option<(usize, Vec<u32>)>> = Vec::with_capacity(descs.len());
        for (vcol, desc) in descs.iter().enumerate() {
            if matches!(desc, ColDesc::SharedPool { .. }) {
                let (vals, nu, rids) = pool_decoded.remove(&(sidx, vcol))
                    .ok_or_else(|| "Missing decoded shared pool col".to_string())?;
                cols.push(vals);
                key_ids_list.push(Some((nu, rids)));
            } else {
                let (vals, kids) = decode_col_with_keys(m, desc, &key_ids_list, &cols, &ds.deltas, &ds.mtf, &ds.dict_strs, &ds.raw_lens, &ds.hex)?;
                cols.push(vals);
                key_ids_list.push(kids);
            }
        }
        schema_cols.push(cols);
    }

    let mut out = Vec::with_capacity(expected_raw);
    let mut hdr_occ = 0usize;
    let mut schema_cur = vec![0usize; bm.schemas.len()];
    let mut pr = 0usize;
    for code in line_codes {
        if (code & 1) != 0 {
            for p in 0..bm.hdr_len {
                match &bm.hdr_delims[p] {
                    HdrDelim::Fixed(v) => out.extend_from_slice(v),
                    HdrDelim::SpacePad => out.extend_from_slice(&hdr_delim_vals[p].as_ref().unwrap()[hdr_occ]),
                }
                out.extend_from_slice(&hdr_cols[p][hdr_occ]);
            }
            hdr_occ += 1;
        }
        let sid = code >> 1;
        if sid == 0 {
            let rl = get_uvar(&ds.raw_lines, &mut pr)? as usize;
            if pr + rl > ds.raw_lines.len() { return Err("Truncated raw line".into()); }
            out.extend_from_slice(&ds.raw_lines[pr..pr + rl]);
            pr += rl;
        } else {
            let sidx = sid - 1;
            let occ = schema_cur[sidx];
            schema_cur[sidx] += 1;
            let sc = &bm.schemas[sidx];
            let mut vcol = 0usize;
            for (p, sl) in sc.slots.iter().enumerate() {
                out.extend_from_slice(&sc.delims[p]);
                match sl {
                    SlotSpec::Lit(w) => out.extend_from_slice(w),
                    SlotSpec::Var => { out.extend_from_slice(&schema_cols[sidx][vcol][occ]); vcol += 1; }
                }
            }
            out.extend_from_slice(&sc.delims[sc.slots.len()]);
        }
    }
    Ok(out)
}

// ----------------------------------------------------------------------------
// 5. 3-TIER INDEX-LESS COMPRESSED SEARCH (`lac_log grep` & `lac_log count`)
//    Tier 1: Block Pruning (meta-only / dict-only)
//    Tier 2: Schema Pruning + Verbatim Static-Template Fast-Path
//    Tier 3: O(1) Selective Column & Row-Level MTF Decoding
//    100% Exact Semantics: zero false negatives, zero false positives
// ----------------------------------------------------------------------------
fn extract_search_anchors(pat: &[u8]) -> Vec<&[u8]> {
    let mut toks = Vec::new();
    let mut i = 0;
    while i < pat.len() {
        while i < pat.len() && !pat[i].is_ascii_alphanumeric() { i += 1; }
        let s = i;
        while i < pat.len() && pat[i].is_ascii_alphanumeric() { i += 1; }
        if i > s { toks.push(&pat[s..i]); }
    }
    toks
}

fn schema_static_matches(sc: &Schema, pat: &[u8]) -> bool {
    let mut seg = Vec::with_capacity(128);
    for (p, sl) in sc.slots.iter().enumerate() {
        seg.extend_from_slice(&sc.delims[p]);
        match sl {
            SlotSpec::Lit(w) => seg.extend_from_slice(w),
            SlotSpec::Var => {
                if contains_subslice(&seg, pat) { return true; }
                seg.clear();
            }
        }
    }
    seg.extend_from_slice(&sc.delims[sc.slots.len()]);
    contains_subslice(&seg, pat)
}

fn hdr_static_matches(bm: &BlockMeta, pat: &[u8]) -> bool {
    if bm.hdr_len == 0 || bm.n_hdr_lines != bm.n_lines { return false; }
    let mut seg = Vec::with_capacity(128);
    for p in 0..bm.hdr_len {
        match &bm.hdr_delims[p] {
            HdrDelim::Fixed(v) => seg.extend_from_slice(v),
            HdrDelim::SpacePad => {
                if contains_subslice(&seg, pat) { return true; }
                seg.clear();
            }
        }
        match &bm.hdr_cols[p] {
            ColDesc::Const(v) => seg.extend_from_slice(v),
            _ => {
                if contains_subslice(&seg, pat) { return true; }
                seg.clear();
            }
        }
    }
    contains_subslice(&seg, pat)
}

fn col_can_contain_tok(desc: &ColDesc, siblings: &[ColDesc], tok: &[u8], dict_strs: &[u8], pools: &[PoolDesc]) -> bool {
    match desc {
        ColDesc::Const(v) => contains_subslice(v, tok),
        ColDesc::IntDelta { .. }
        | ColDesc::IntMtfDelta { .. }
        | ColDesc::HmsPart { .. }
        | ColDesc::HmsFracPart { .. }
        | ColDesc::HmsSyncPart { .. }
        | ColDesc::IntU8 { .. }
        | ColDesc::IntU16Split { .. }
        | ColDesc::IntD16Split { .. }
        | ColDesc::IntD32Split { .. }
        | ColDesc::IntKeyedDelta { .. }
        | ColDesc::IntKeyedD16Split { .. }
        | ColDesc::DictMtfIpv4 { .. }
        | ColDesc::DictKeyedIpv4 { .. } => is_pure_digits(tok),
        ColDesc::DictMtfHex { .. } | ColDesc::DictKeyedHex { .. } | ColDesc::HexRaw { .. } => is_lower_hex(tok),
        ColDesc::DictMtfPrefixI64 { prefix, .. } | ColDesc::DictKeyedPrefixI64 { prefix, .. } => {
            is_pure_digits(tok) || contains_subslice(prefix, tok)
                || prefix.last().map(|&c| c.is_ascii_alphanumeric()).unwrap_or(false)
        }
        ColDesc::DictMtfStr { ds_off, ds_len, .. }
        | ColDesc::DictKeyedStr { ds_off, ds_len, .. }
        | ColDesc::RawStr { ds_off, ds_len, .. } => {
            contains_subslice(&dict_strs[*ds_off..*ds_off + *ds_len], tok)
        }
        ColDesc::HmsFracPrefixedHour { prefix_col, .. } => {
            is_pure_digits(tok) || col_can_contain_tok(prefix_col, &[], tok, dict_strs, pools)
        }
        ColDesc::EqPrev { src_col, exc_col, .. } => {
            siblings.get(*src_col).map(|s| col_can_contain_tok(s, siblings, tok, dict_strs, pools)).unwrap_or(true)
                || exc_col.as_ref().map(|e| col_can_contain_tok(e, &[], tok, dict_strs, pools)).unwrap_or(false)
        }
        ColDesc::SubSplit { delims, cols } => {
            delims.iter().any(|d| contains_subslice(d, tok))
                || cols.iter().any(|c| col_can_contain_tok(c, cols, tok, dict_strs, pools))
        }
        ColDesc::StructSubSplit { lits, outlier_col, cols, .. } => {
            is_pure_digits(tok)
                || lits.iter().any(|l| contains_subslice(l, tok)
                    || l.last().map(|&c| c.is_ascii_alphanumeric()).unwrap_or(false)
                    || l.first().map(|&c| c.is_ascii_alphanumeric()).unwrap_or(false))
                || cols.iter().any(|c| col_can_contain_tok(c, cols, tok, dict_strs, pools))
                || outlier_col.as_ref().map(|oc| col_can_contain_tok(oc, &[], tok, dict_strs, pools)).unwrap_or(false)
        }
        ColDesc::SharedPool { pool_id } => match &pools[*pool_id].dict_kind {
            PoolDictKind::Str { ds_off, ds_len, .. } => contains_subslice(&dict_strs[*ds_off..*ds_off + *ds_len], tok),
            PoolDictKind::Hex { .. } => is_lower_hex(tok),
            PoolDictKind::Ipv4 { .. } => is_pure_digits(tok),
            PoolDictKind::PrefixI64 { prefix, .. } => {
                is_pure_digits(tok) || contains_subslice(prefix, tok)
                    || prefix.last().map(|&c| c.is_ascii_alphanumeric()).unwrap_or(false)
            }
        },
    }
}

struct GrepBlockResult {
    matches: usize,
    blk_pruned: bool,
    schemas_total: usize,
    schemas_pruned: usize,
    samples: Vec<Vec<u8>>,
}

fn grep_json_block(blk_body: &[u8], expected_raw: usize, pat: &[u8], count_only: bool) -> Result<GrepBlockResult, String> {
    let slices = read_block_stream_slices(blk_body)?;
    // 100% Sound Tier-1 JSON Pruning (accounts for auto-LCP/LCS + >=6-byte REC_SUBST):
    // Any alphanumeric anchor of len >= 10 formed from LCP + (lit | REC_SUBST(>=6))* + LCS
    // MUST contain at least one contiguous 4-byte window present in meta, dict_strs, or raw_lines
    let anchors = extract_search_anchors(pat);
    let strong_anchors: Vec<&[u8]> = anchors.iter().copied()
        .filter(|a| a.len() >= 10 && !is_pure_digits(a) && !(is_lower_hex(a) && slices[6].0 > 0))
        .collect();
    if !strong_anchors.is_empty() {
        let meta = lz_decompress(slices[0].1, slices[0].0)?;
        let dict_strs = lz_decompress(slices[4].1, slices[4].0)?;
        let raw_lines = lz_decompress(slices[7].1, slices[7].0)?;
        let mut all_ok = true;
        for &a in &strong_anchors {
            let mut any_4gram = false;
            for w in a.windows(4) {
                if contains_subslice(&meta, w) || contains_subslice(&dict_strs, w) || contains_subslice(&raw_lines, w) {
                    any_4gram = true;
                    break;
                }
            }
            if !any_4gram { all_ok = false; break; }
        }
        if !all_ok {
            return Ok(GrepBlockResult { matches: 0, blk_pruned: true, schemas_total: 1, schemas_pruned: 1, samples: Vec::new() });
        }
    }
    let data = decompress_json_block(blk_body, expected_raw)?;
    let mut matches = 0usize;
    let mut samples = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            let line = &data[start..=i];
            if contains_subslice(line, pat) {
                matches += 1;
                if !count_only && samples.len() < 3 { samples.push(line.to_vec()); }
            }
            start = i + 1;
        }
    }
    if start < data.len() {
        let line = &data[start..];
        if contains_subslice(line, pat) {
            matches += 1;
            if !count_only && samples.len() < 3 { samples.push(line.to_vec()); }
        }
    }
    Ok(GrepBlockResult { matches, blk_pruned: false, schemas_total: 1, schemas_pruned: 0, samples })
}

fn grep_block(blk: &[u8], expected_raw: usize, pat: &[u8], count_only: bool) -> Result<GrepBlockResult, String> {
    if blk.is_empty() { return Err("Empty block".into()); }
    if blk[0] == BLK_MODE_RAW_LZ {
        let data = lz_decompress(&blk[1..], expected_raw)?;
        let mut matches = 0usize; let mut samples = Vec::new(); let mut start = 0usize;
        for (i, &b) in data.iter().enumerate() {
            if b == b'\n' {
                let line = &data[start..=i];
                if contains_subslice(line, pat) { matches += 1; if !count_only && samples.len() < 3 { samples.push(line.to_vec()); } }
                start = i + 1;
            }
        }
        if start < data.len() {
            let line = &data[start..];
            if contains_subslice(line, pat) { matches += 1; if !count_only && samples.len() < 3 { samples.push(line.to_vec()); } }
        }
        return Ok(GrepBlockResult { matches, blk_pruned: false, schemas_total: 1, schemas_pruned: 0, samples });
    }
    if blk[0] == BLK_MODE_JSON { return grep_json_block(&blk[1..], expected_raw, pat, count_only); }
    let slices = read_block_stream_slices(&blk[1..])?;
    let meta = lz_decompress(slices[0].1, slices[0].0)?;
    let bm = parse_block_meta(&meta)?;
    let n_schemas = bm.schemas.len();

    let pat_toks = extract_search_anchors(pat);
    // Strict delimiters cannot appear inside compound tokens ('.', '-', '_' CAN appear inside IPv4/hostnames/identifiers)
    let pat_non_alnum: Vec<u8> = pat.iter().copied()
        .filter(|&c| !c.is_ascii_alphanumeric() && c != b'.' && c != b'-' && c != b'_')
        .collect();
    let is_single_alnum_pat = !pat.is_empty() && pat.iter().all(|c| c.is_ascii_alphanumeric());

    // Precompute header delimiter byte set (for sound delimiter pruning)
    let mut hdr_delim_set = [false; 256];
    for d in &bm.hdr_delims {
        match d {
            HdrDelim::Fixed(v) => { for &b in v { hdr_delim_set[b as usize] = true; } }
            HdrDelim::SpacePad => { hdr_delim_set[b' ' as usize] = true; }
        }
    }

    // Tier 2A: Meta-only Static Delimiter Filter + Verbatim Static Template Match
    let mut static_hit = vec![false; n_schemas];
    let mut cand_schema = vec![false; n_schemas];
    let mut any_need_dict = false;
    let hdr_always_hit = hdr_static_matches(&bm, pat);

    for sidx in 0..n_schemas {
        if hdr_always_hit || schema_static_matches(&bm.schemas[sidx], pat) {
            static_hit[sidx] = true;
            cand_schema[sidx] = true;
            continue;
        }
        // Check delimiter soundness: every non-alnum char in pat MUST appear in hdr_delims or sc.delims
        if !pat_non_alnum.is_empty() {
            let mut sc_dset = hdr_delim_set;
            for d in &bm.schemas[sidx].delims { for &b in d { sc_dset[b as usize] = true; } }
            if !pat_non_alnum.iter().all(|&b| sc_dset[b as usize]) {
                continue; // Provably IMPOSSIBLE for this schema to contain pat
            }
        }
        cand_schema[sidx] = true;
        any_need_dict = true;
    }

    // Tier 2B: Dictionary-Level Schema Pruning (decompress dict_strs only if needed)
    let mut dict_strs_opt: Option<Vec<u8>> = None;
    let mut raw_lens_opt: Option<Vec<u8>> = None;
    if any_need_dict && !pat_toks.is_empty() {
        let ds = lz_decompress(slices[4].1, slices[4].0)?;
        for sidx in 0..n_schemas {
            if !cand_schema[sidx] || static_hit[sidx] { continue; }
            let sc = &bm.schemas[sidx];
            // Every alphanumeric chunk in pat MUST be producible by at least 1 lit/hdr/body column
            let mut ok_all = true;
            for &t in &pat_toks {
                let mut found = false;
                for sl in &sc.slots {
                    if let SlotSpec::Lit(w) = sl {
                        if contains_subslice(w, t) { found = true; break; }
                    }
                }
                if !found {
                    for desc in &bm.hdr_cols {
                        if col_can_contain_tok(desc, &bm.hdr_cols, t, &ds, &bm.pools) { found = true; break; }
                    }
                }
                if !found {
                    for desc in &bm.schema_cols[sidx] {
                        if col_can_contain_tok(desc, &bm.schema_cols[sidx], t, &ds, &bm.pools) { found = true; break; }
                    }
                }
                if !found { ok_all = false; break; }
            }
            if !ok_all { cand_schema[sidx] = false; }
        }
        dict_strs_opt = Some(ds);
    }

    let schemas_surviving = cand_schema.iter().filter(|&&b| b).count();
    let schemas_pruned = n_schemas - schemas_surviving;

    // Check raw fallback lines if present
    let has_raw_lines = slices[7].0 > 0;
    let mut raw_lines_opt: Option<Vec<u8>> = None;
    let mut raw_direct_matches = 0usize;
    let mut raw_need_hdr_check = false;
    let mut samples: Vec<Vec<u8>> = Vec::new();

    if has_raw_lines {
        let rl = lz_decompress(slices[7].1, slices[7].0)?;
        let mut hdr_can_touch = false;
        if bm.hdr_len > 0 {
            if pat_toks.is_empty() {
                hdr_can_touch = true;
            } else {
                let ds_ref = if let Some(ref ds) = dict_strs_opt { ds } else {
                    dict_strs_opt = Some(lz_decompress(slices[4].1, slices[4].0)?);
                    dict_strs_opt.as_ref().unwrap()
                };
                // Only need header on raw lines if pat can start/exist inside hdr
                hdr_can_touch = pat_toks.iter().any(|&t| bm.hdr_cols.iter().any(|d| col_can_contain_tok(d, &bm.hdr_cols, t, ds_ref, &bm.pools)));
            }
        }
        if contains_subslice(&rl, pat) {
            let mut pr = 0usize;
            while pr < rl.len() {
                let l = get_uvar(&rl, &mut pr)? as usize;
                let line = &rl[pr..pr + l];
                pr += l;
                if contains_subslice(line, pat) {
                    raw_direct_matches += 1;
                    if !count_only && bm.hdr_len == 0 && samples.len() < 3 {
                        samples.push(line.to_vec());
                    }
                }
            }
            // Only need full header reconstruction on raw lines if hdr itself could add matches OR we need full formatted samples
            if bm.hdr_len > 0 && (hdr_can_touch || (!count_only && samples.len() < 3 && raw_direct_matches > 0)) {
                raw_need_hdr_check = true;
            }
        } else if hdr_can_touch {
            raw_need_hdr_check = true;
        }
        raw_lines_opt = Some(rl);
    }

    // Fast Exit 1: zero surviving schemas AND no header-raw check needed
    if schemas_surviving == 0 && !raw_need_hdr_check {
        return Ok(GrepBlockResult {
            matches: raw_direct_matches,
            blk_pruned: true,
            schemas_total: n_schemas,
            schemas_pruned,
            samples,
        });
    }

    // Fast Exit 2 (count_only): all surviving schemas are static_hit AND no header-raw check
    if count_only && !raw_need_hdr_check && (0..n_schemas).all(|s| !cand_schema[s] || static_hit[s]) {
        let mut matches = raw_direct_matches;
        for sidx in 0..n_schemas {
            if static_hit[sidx] { matches += bm.schema_counts[sidx]; }
        }
        return Ok(GrepBlockResult {
            matches,
            blk_pruned: true,
            schemas_total: n_schemas,
            schemas_pruned,
            samples,
        });
    }

    // Tier 3: Selective O(1) Column & Row Decoding
    // Check if we can answer some surviving schemas purely from 1 selective DictMtfStr column (body-only single-token IFF)
    let mut mtf_opt: Option<Vec<u8>> = None;
    let mut deltas_opt: Option<Vec<u8>> = None;
    let mut hex_opt: Option<Vec<u8>> = None;

    let mut matches = 0usize;
    let mut schema_hit_occs: Vec<Option<Vec<usize>>> = vec![None; n_schemas]; // Some(occs) = exact row subset to reconstruct
    let mut schema_done_in_count = vec![false; n_schemas];

    if is_single_alnum_pat {
        let ds = if let Some(ref d) = dict_strs_opt { d } else {
            dict_strs_opt = Some(lz_decompress(slices[4].1, slices[4].0)?);
            dict_strs_opt.as_ref().unwrap()
        };
        let hdr_can_match = bm.hdr_cols.iter().any(|d| col_can_contain_tok(d, &bm.hdr_cols, pat, ds, &bm.pools));
        if !hdr_can_match {
            for sidx in 0..n_schemas {
                if !cand_schema[sidx] || static_hit[sidx] { continue; }
                // Count how many variable columns of sc can contain `pat`
                let mut matching_cols = Vec::new();
                for (ci, desc) in bm.schema_cols[sidx].iter().enumerate() {
                    if col_can_contain_tok(desc, &bm.schema_cols[sidx], pat, ds, &bm.pools) { matching_cols.push(ci); }
                }
                if matching_cols.len() == 1 {
                    let ci = matching_cols[0];
                    if let ColDesc::DictMtfStr { rel_age, mtf_off, mtf_len, .. } = bm.schema_cols[sidx][ci] {
                        if raw_lens_opt.is_none() { raw_lens_opt = Some(lz_decompress(slices[5].1, slices[5].0)?); }
                        if mtf_opt.is_none() { mtf_opt = Some(lz_decompress(slices[3].1, slices[3].0)?); }
                        let dict = decode_dict_entries(&bm.schema_cols[sidx][ci], ds, raw_lens_opt.as_ref().unwrap(), &[])?;
                        let hit_id: Vec<bool> = dict.iter().map(|w| contains_subslice(w, pat)).collect();
                        let m = bm.schema_counts[sidx];
                        let ids = decode_mtf_ids(m, &mtf_opt.as_ref().unwrap()[mtf_off..mtf_off + mtf_len], rel_age)?;
                        let mut occs = Vec::new();
                        for (occ, &id) in ids.iter().enumerate() {
                            if id < hit_id.len() && hit_id[id] { occs.push(occ); }
                        }
                        if occs.is_empty() {
                            cand_schema[sidx] = false; // Exact 0 rows
                        } else if count_only {
                            matches += occs.len();
                            schema_done_in_count[sidx] = true;
                        } else {
                            schema_hit_occs[sidx] = Some(occs);
                        }
                    }
                }
            }
        }
    }

    // Add static_hit schemas in count_only mode
    if count_only {
        for sidx in 0..n_schemas {
            if static_hit[sidx] {
                matches += bm.schema_counts[sidx];
                schema_done_in_count[sidx] = true;
            }
        }
        let any_left = (0..n_schemas).any(|s| cand_schema[s] && !schema_done_in_count[s]);
        if !any_left && !raw_need_hdr_check {
            return Ok(GrepBlockResult {
                matches: matches + raw_direct_matches,
                blk_pruned: true,
                schemas_total: n_schemas,
                schemas_pruned,
                samples,
            });
        }
    }

    // Reconstruct only surviving schemas (and only matching rows when schema_hit_occs is set)
    let active_schemas: Vec<usize> = (0..n_schemas)
        .filter(|&s| cand_schema[s] && !schema_done_in_count[s])
        .collect();
    if active_schemas.is_empty() && !raw_need_hdr_check {
        return Ok(GrepBlockResult {
            matches: matches + raw_direct_matches,
            blk_pruned: true,
            schemas_total: n_schemas,
            schemas_pruned,
            samples,
        });
    }

    // Lazily decompress only the streams needed by active_schemas + header + active shared pools
    let mut need_pools = vec![false; bm.pools.len()];
    for &sidx in &active_schemas {
        for d in &bm.schema_cols[sidx] {
            if let ColDesc::SharedPool { pool_id } = *d { need_pools[pool_id] = true; }
        }
    }
    let pool_needs_hdr = need_pools.iter().enumerate().any(|(pid, &req)| req && bm.pools[pid].session_col.is_some());
    let need_hdr = bm.hdr_len > 0 && (pool_needs_hdr || !count_only || raw_need_hdr_check || active_schemas.iter().any(|&s| !static_hit[s]));
    let mut need_d = false; let mut need_m = false; let mut need_ds = false; let mut need_rl = false; let mut need_hx = false;
    for (pid, &req) in need_pools.iter().enumerate() {
        if !req { continue; }
        need_m = true;
        match bm.pools[pid].dict_kind {
            PoolDictKind::Str { .. } => { need_ds = true; need_rl = true; }
            PoolDictKind::Hex { .. } | PoolDictKind::Ipv4 { .. } | PoolDictKind::PrefixI64 { .. } => { need_hx = true; }
        }
    }
    fn mark_desc_rec(d: &ColDesc, nd: &mut bool, nm: &mut bool, nds: &mut bool, nrl: &mut bool, nhx: &mut bool) {
        match d {
            ColDesc::Const(_) => {}
            ColDesc::IntDelta { .. } | ColDesc::HmsPart { .. } | ColDesc::IntKeyedDelta { .. } => { *nd = true; }
            ColDesc::HmsFracPart { split_hex, .. } => { if *split_hex { *nhx = true; } else { *nd = true; } }
            ColDesc::HmsFracPrefixedHour { prefix_col, hms } => {
                mark_desc_rec(prefix_col, nd, nm, nds, nrl, nhx);
                mark_desc_rec(hms, nd, nm, nds, nrl, nhx);
            }
            ColDesc::IntMtfDelta { .. } => { *nm = true; *nd = true; }
            ColDesc::IntU8 { .. } | ColDesc::IntU16Split { .. } | ColDesc::IntD16Split { .. } | ColDesc::IntD32Split { .. }
            | ColDesc::IntKeyedD16Split { .. } | ColDesc::HexRaw { .. } | ColDesc::HmsSyncPart { .. } => { *nhx = true; }
            ColDesc::EqPrev { exc_col, .. } => {
                if let Some(ec) = exc_col { *nm = true; mark_desc_rec(ec, nd, nm, nds, nrl, nhx); }
            }
            ColDesc::DictMtfHex { .. } | ColDesc::DictMtfIpv4 { .. } | ColDesc::DictMtfPrefixI64 { .. }
            | ColDesc::DictKeyedHex { .. } | ColDesc::DictKeyedIpv4 { .. } | ColDesc::DictKeyedPrefixI64 { .. } => { *nm = true; *nhx = true; }
            ColDesc::DictMtfStr { .. } | ColDesc::DictKeyedStr { .. } => { *nm = true; *nds = true; *nrl = true; }
            ColDesc::RawStr { .. } => { *nds = true; *nrl = true; }
            ColDesc::SharedPool { .. } => { *nm = true; }
            ColDesc::SubSplit { cols, .. } => { for c in cols { mark_desc_rec(c, nd, nm, nds, nrl, nhx); } }
            ColDesc::StructSubSplit { outlier_col, cols, .. } => {
                if let Some(oc) = outlier_col { *nm = true; mark_desc_rec(oc, nd, nm, nds, nrl, nhx); }
                for c in cols { mark_desc_rec(c, nd, nm, nds, nrl, nhx); }
            }
        }
    }
    if need_hdr {
        for opt_d in &bm.hdr_delim_cols { if let Some(d) = opt_d { mark_desc_rec(d, &mut need_d, &mut need_m, &mut need_ds, &mut need_rl, &mut need_hx); } }
        for d in &bm.hdr_cols { mark_desc_rec(d, &mut need_d, &mut need_m, &mut need_ds, &mut need_rl, &mut need_hx); }
    }
    for &sidx in &active_schemas { for d in &bm.schema_cols[sidx] { mark_desc_rec(d, &mut need_d, &mut need_m, &mut need_ds, &mut need_rl, &mut need_hx); } }

    let schema_ids = lz_decompress(slices[1].1, slices[1].0)?;
    if need_d && deltas_opt.is_none() { deltas_opt = Some(lz_decompress(slices[2].1, slices[2].0)?); }
    if need_m && mtf_opt.is_none() { mtf_opt = Some(lz_decompress(slices[3].1, slices[3].0)?); }
    if need_ds && dict_strs_opt.is_none() { dict_strs_opt = Some(lz_decompress(slices[4].1, slices[4].0)?); }
    if need_rl && raw_lens_opt.is_none() { raw_lens_opt = Some(lz_decompress(slices[5].1, slices[5].0)?); }
    if need_hx && hex_opt.is_none() { hex_opt = Some(lz_decompress(slices[6].1, slices[6].0)?); }

    let empty = Vec::new();
    let d_ref = deltas_opt.as_ref().unwrap_or(&empty);
    let m_ref = mtf_opt.as_ref().unwrap_or(&empty);
    let ds_ref = dict_strs_opt.as_ref().unwrap_or(&empty);
    let rl_ref = raw_lens_opt.as_ref().unwrap_or(&empty);
    let hx_ref = hex_opt.as_ref().unwrap_or(&empty);
    let raw_ref = raw_lines_opt.as_ref().unwrap_or(&empty);

    // Decode only header (if needed), needed shared pools, and only active_schemas' columns
    let mut hdr_delim_vals: Vec<Option<Vec<Vec<u8>>>> = Vec::new();
    let mut hdr_cols = Vec::new();
    if need_hdr {
        for opt_d in &bm.hdr_delim_cols {
            if let Some(desc) = opt_d {
                hdr_delim_vals.push(Some(decode_col_from_desc(bm.n_hdr_lines, desc, d_ref, m_ref, ds_ref, rl_ref, hx_ref)?));
            } else {
                hdr_delim_vals.push(None);
            }
        }
        let mut hdr_key_ids: Vec<Option<(usize, Vec<u32>)>> = Vec::with_capacity(bm.hdr_len);
        for desc in &bm.hdr_cols {
            let (vals, kids) = decode_col_with_keys(bm.n_hdr_lines, desc, &hdr_key_ids, &hdr_cols, d_ref, m_ref, ds_ref, rl_ref, hx_ref)?;
            hdr_cols.push(vals);
            hdr_key_ids.push(kids);
        }
    }
    let mut pool_decoded: HashMap<(usize, usize), (Vec<Vec<u8>>, usize, Vec<u32>)> = HashMap::new();
    if need_pools.iter().any(|&r| r) {
        let mut ps = 0usize;
        let mut line_codes = Vec::with_capacity(bm.n_lines);
        for _ in 0..bm.n_lines { line_codes.push(get_uvar(&schema_ids, &mut ps)? as usize); }
        for (pid, &req) in need_pools.iter().enumerate() {
            if !req { continue; }
            let pm = decode_shared_pool(pid, &bm, &line_codes, &hdr_cols, m_ref, ds_ref, rl_ref, hx_ref)?;
            for (k, v) in pm { pool_decoded.insert(k, v); }
        }
    }
    let mut active_cols: HashMap<usize, Vec<Vec<Vec<u8>>>> = HashMap::with_capacity(active_schemas.len());
    for &sidx in &active_schemas {
        let m = bm.schema_counts[sidx];
        let mut cols = Vec::with_capacity(bm.schema_cols[sidx].len());
        let mut key_ids_list: Vec<Option<(usize, Vec<u32>)>> = Vec::with_capacity(bm.schema_cols[sidx].len());
        for (vcol, desc) in bm.schema_cols[sidx].iter().enumerate() {
            if matches!(desc, ColDesc::SharedPool { .. }) {
                let (vals, nu, rids) = pool_decoded.remove(&(sidx, vcol))
                    .ok_or_else(|| "Missing decoded shared pool col in grep".to_string())?;
                cols.push(vals);
                key_ids_list.push(Some((nu, rids)));
            } else {
                let (vals, kids) = decode_col_with_keys(m, desc, &key_ids_list, &cols, d_ref, m_ref, ds_ref, rl_ref, hx_ref)?;
                cols.push(vals);
                key_ids_list.push(kids);
            }
        }
        active_cols.insert(sidx, cols);
    }

    // Build fast row-filter lookup for schemas with precomputed hit_occs
    let mut hit_pos: Vec<usize> = vec![0; n_schemas];
    let mut schema_cur = vec![0usize; n_schemas];
    let mut hdr_occ = 0usize;
    let mut pr = 0usize;
    let mut psid = 0usize;
    let mut line_buf = Vec::with_capacity(256);

    for _ in 0..bm.n_lines {
        let code = get_uvar(&schema_ids, &mut psid)? as usize;
        let hh = (code & 1) != 0;
        let cur_hdr_occ = hdr_occ;
        if hh { hdr_occ += 1; }
        let sid = code >> 1;

        if sid == 0 {
            let rl = get_uvar(raw_ref, &mut pr)? as usize;
            let raw_tail = &raw_ref[pr..pr + rl];
            pr += rl;
            if raw_need_hdr_check {
                line_buf.clear();
                if hh && need_hdr {
                    for p in 0..bm.hdr_len {
                        match &bm.hdr_delims[p] {
                            HdrDelim::Fixed(v) => line_buf.extend_from_slice(v),
                            HdrDelim::SpacePad => line_buf.extend_from_slice(&hdr_delim_vals[p].as_ref().unwrap()[cur_hdr_occ]),
                        }
                        line_buf.extend_from_slice(&hdr_cols[p][cur_hdr_occ]);
                    }
                }
                line_buf.extend_from_slice(raw_tail);
                if contains_subslice(&line_buf, pat) {
                    matches += 1;
                    if !count_only && samples.len() < 3 { samples.push(line_buf.clone()); }
                }
            } else if !has_raw_lines {
                // unreachable
            }
            continue;
        }

        let sidx = sid - 1;
        let occ = schema_cur[sidx];
        schema_cur[sidx] += 1;
        if !cand_schema[sidx] || schema_done_in_count[sidx] { continue; }

        // If we already narrowed exact row occurrences via Tier-3 MTF filter, skip non-matching rows in O(1)
        if let Some(ref occs) = schema_hit_occs[sidx] {
            let hp = hit_pos[sidx];
            if hp >= occs.len() || occs[hp] != occ { continue; }
            hit_pos[sidx] = hp + 1;
            // Guaranteed match Only reconstruct if we still need sample lines
            matches += 1;
            if !count_only && samples.len() < 3 {
                line_buf.clear();
                if hh && need_hdr {
                    for p in 0..bm.hdr_len {
                        match &bm.hdr_delims[p] {
                            HdrDelim::Fixed(v) => line_buf.extend_from_slice(v),
                            HdrDelim::SpacePad => line_buf.extend_from_slice(&hdr_delim_vals[p].as_ref().unwrap()[cur_hdr_occ]),
                        }
                        line_buf.extend_from_slice(&hdr_cols[p][cur_hdr_occ]);
                    }
                }
                let sc = &bm.schemas[sidx];
                let cols = &active_cols[&sidx];
                let mut vcol = 0usize;
                for (p, sl) in sc.slots.iter().enumerate() {
                    line_buf.extend_from_slice(&sc.delims[p]);
                    match sl {
                        SlotSpec::Lit(w) => line_buf.extend_from_slice(w),
                        SlotSpec::Var => { line_buf.extend_from_slice(&cols[vcol][occ]); vcol += 1; }
                    }
                }
                line_buf.extend_from_slice(&sc.delims[sc.slots.len()]);
                samples.push(line_buf.clone());
            }
            continue;
        }

        // Static-match schema in grep mode: guaranteed match, only format if collecting samples
        if static_hit[sidx] {
            matches += 1;
            if !count_only && samples.len() < 3 {
                line_buf.clear();
                if hh && need_hdr {
                    for p in 0..bm.hdr_len {
                        match &bm.hdr_delims[p] {
                            HdrDelim::Fixed(v) => line_buf.extend_from_slice(v),
                            HdrDelim::SpacePad => line_buf.extend_from_slice(&hdr_delim_vals[p].as_ref().unwrap()[cur_hdr_occ]),
                        }
                        line_buf.extend_from_slice(&hdr_cols[p][cur_hdr_occ]);
                    }
                }
                let sc = &bm.schemas[sidx];
                let cols = &active_cols[&sidx];
                let mut vcol = 0usize;
                for (p, sl) in sc.slots.iter().enumerate() {
                    line_buf.extend_from_slice(&sc.delims[p]);
                    match sl {
                        SlotSpec::Lit(w) => line_buf.extend_from_slice(w),
                        SlotSpec::Var => { line_buf.extend_from_slice(&cols[vcol][occ]); vcol += 1; }
                    }
                }
                line_buf.extend_from_slice(&sc.delims[sc.slots.len()]);
                samples.push(line_buf.clone());
            }
            continue;
        }

        // General surviving schema: reconstruct this line and verify exact substring match
        line_buf.clear();
        if hh && need_hdr {
            for p in 0..bm.hdr_len {
                match &bm.hdr_delims[p] {
                    HdrDelim::Fixed(v) => line_buf.extend_from_slice(v),
                    HdrDelim::SpacePad => line_buf.extend_from_slice(&hdr_delim_vals[p].as_ref().unwrap()[cur_hdr_occ]),
                }
                line_buf.extend_from_slice(&hdr_cols[p][cur_hdr_occ]);
            }
        }
        let sc = &bm.schemas[sidx];
        let cols = &active_cols[&sidx];
        let mut vcol = 0usize;
        for (p, sl) in sc.slots.iter().enumerate() {
            line_buf.extend_from_slice(&sc.delims[p]);
            match sl {
                SlotSpec::Lit(w) => line_buf.extend_from_slice(w),
                SlotSpec::Var => { line_buf.extend_from_slice(&cols[vcol][occ]); vcol += 1; }
            }
        }
        line_buf.extend_from_slice(&sc.delims[sc.slots.len()]);
        if contains_subslice(&line_buf, pat) {
            matches += 1;
            if !count_only && samples.len() < 3 { samples.push(line_buf.clone()); }
        }
    }

    if !raw_need_hdr_check { matches += raw_direct_matches; }
    Ok(GrepBlockResult {
        matches,
        blk_pruned: false,
        schemas_total: n_schemas,
        schemas_pruned,
        samples,
    })
}

// ----------------------------------------------------------------------------
// 6. BOUNDED-RAM STREAMING MULTI-CORE ARCHIVE DRIVER & CLI (0 CRATES)
//    Archive Format v9 (Stream-Framed Blocks):
//      MAGIC(4) | VERSION(1)
//      Repeated Blocks: [comp_len(4), raw_len(4), payload[comp_len]]
//      End Sentinel:    [0u32, 0u32] | orig_len(8) | n_blocks(4)
// ----------------------------------------------------------------------------
fn split_lines_exact(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::with_capacity(data.len() / 80 + 16);
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' { lines.push(&data[start..=i]); start = i + 1; }
    }
    if start < data.len() { lines.push(&data[start..]); }
    lines
}

fn read_line_chunk<R: BufRead>(reader: &mut R, max_lines: usize, max_bytes: usize) -> Result<(Vec<u8>, Vec<usize>), String> {
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024 * 1024));
    let mut ends = Vec::with_capacity(max_lines.min(65536));
    let mut line = Vec::with_capacity(256);
    while ends.len() < max_lines && buf.len() < max_bytes {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).map_err(|e| format!("Read error: {}", e))?;
        if n == 0 { break; }
        buf.extend_from_slice(&line);
        ends.push(buf.len());
    }
    Ok((buf, ends))
}

fn compress_file_streaming(in_path: &str, out_path: &str, verbose: bool) -> Result<(u64, u64, String, f64), String> {
    let is_stdin = in_path == "-";
    let is_stdout = out_path == "-";
    let file_len = if is_stdin { u64::MAX } else {
        std::fs::metadata(in_path).map_err(|e| format!("Stat failed: {}", e))?.len()
    };
    let n_threads = thread::available_parallelism().map(|v| v.get()).unwrap_or(1).min(16);

    let out_sink: Box<dyn Write> = if is_stdout {
        Box::new(std::io::stdout())
    } else {
        Box::new(File::create(out_path).map_err(|e| format!("Create failed: {}", e))?)
    };
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, out_sink);
    writer.write_all(MAGIC).map_err(|e| e.to_string())?;
    writer.write_all(&[VERSION]).map_err(|e| e.to_string())?;
    let mut comp_bytes = 5u64;

    let mut sha = Sha256::new();
    let mut total_raw = 0u64;
    let mut total_lines = 0usize;
    let mut total_blocks = 0u32;
    let mut tot_schemas = 0usize;
    let mut tot_raw_lines = 0usize;
    let mut avg_hdr = 0usize;

    let t0 = Instant::now();
    if file_len <= 100 * 1024 * 1024 {
        // Fast path for <= 100 MB files: balanced parallel split across all CPU cores
        let mut f = File::open(in_path).map_err(|e| e.to_string())?;
        let mut data = Vec::with_capacity(file_len as usize);
        f.read_to_end(&mut data).map_err(|e| e.to_string())?;
        sha.update(&data);
        total_raw = data.len() as u64;
        let lines = split_lines_exact(&data);
        total_lines = lines.len();
        let mut ranges: Vec<(usize, usize, usize)> = Vec::new();
        if data.len() >= 52_000_000 && lines.len() >= 1024 {
            // Cohesive split for 52..100 MB files: 2 parallel blocks (keeps dictionaries & LZMA context whole)
            let n_parts = if data.len() >= 80_000_000 { n_threads.min(3) } else { n_threads.min(2) };
            let target_b = (data.len() + n_parts - 1) / n_parts;
            let mut s = 0;
            while s < lines.len() {
                let mut e = s; let mut acc = 0usize;
                while e < lines.len() && (acc < target_b || e == s) && (e - s) < BLOCK_LINES {
                    acc += lines[e].len(); e += 1;
                }
                ranges.push((s, e, acc));
                s = e;
            }
        } else if !lines.is_empty() {
            ranges.push((0, lines.len(), data.len()));
        }
        let n_blocks = ranges.len();
        let mut results: Vec<Option<(Vec<u8>, BlockStats, usize)>> = (0..n_blocks).map(|_| None).collect();
        if n_blocks <= 1 || n_threads <= 1 {
            for (bi, &(s, e, rlen)) in ranges.iter().enumerate() {
                let (b, st) = compress_block_auto(&lines[s..e]);
                results[bi] = Some((b, st, rlen));
            }
        } else {
            let workers = n_threads.min(n_blocks);
            let chunk_sz = (n_blocks + workers - 1) / workers;
            thread::scope(|sc| {
                let mut rem = results.as_mut_slice();
                for wi in 0..workers {
                    let b_start = wi * chunk_sz;
                    if b_start >= n_blocks { break; }
                    let b_cnt = chunk_sz.min(n_blocks - b_start);
                    let (slot, rest) = rem.split_at_mut(b_cnt);
                    rem = rest;
                    let lines_ref = &lines;
                    let ranges_ref = &ranges;
                    sc.spawn(move || {
                        for k in 0..b_cnt {
                            let bi = b_start + k;
                            let (s, e, rlen) = ranges_ref[bi];
                            let (b, st) = compress_block_auto(&lines_ref[s..e]);
                            slot[k] = Some((b, st, rlen));
                        }
                    });
                }
            });
        }
        for r in results {
            let (b, st, rlen) = r.unwrap();
            writer.write_all(&(b.len() as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            writer.write_all(&(rlen as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            writer.write_all(&b).map_err(|e| e.to_string())?;
            comp_bytes += 8 + b.len() as u64;
            total_blocks += 1;
            tot_schemas += st.n_schemas;
            tot_raw_lines += st.n_raw_lines;
            avg_hdr += st.hdr_toks;
        }
    } else {
        // Bounded-RAM streaming multi-core batch path for multi-GB files (> 100 MB) and stdin pipes
        let in_src: Box<dyn Read> = if is_stdin {
            Box::new(std::io::stdin())
        } else {
            Box::new(File::open(in_path).map_err(|e| e.to_string())?)
        };
        let mut reader = BufReader::with_capacity(4 * 1024 * 1024, in_src);
        loop {
            let mut batch: Vec<(Vec<u8>, Vec<usize>)> = Vec::with_capacity(n_threads);
            for _ in 0..n_threads {
                let (buf, ends) = read_line_chunk(&mut reader, BLOCK_LINES, BLOCK_MAX_BYTES)?;
                if ends.is_empty() { break; }
                sha.update(&buf);
                total_raw += buf.len() as u64;
                total_lines += ends.len();
                batch.push((buf, ends));
            }
            if batch.is_empty() { break; }
            let nb = batch.len();
            let mut results: Vec<Option<(Vec<u8>, BlockStats, usize)>> = (0..nb).map(|_| None).collect();
            if nb == 1 || n_threads <= 1 {
                let (ref buf, ref ends) = batch[0];
                let mut lines = Vec::with_capacity(ends.len());
                let mut s = 0usize;
                for &e in ends { lines.push(&buf[s..e]); s = e; }
                let (b, st) = compress_block_auto(&lines);
                results[0] = Some((b, st, buf.len()));
            } else {
                thread::scope(|sc| {
                    let mut rem = results.as_mut_slice();
                    for bi in 0..nb {
                        let (slot, rest) = rem.split_at_mut(1);
                        rem = rest;
                        let (ref buf, ref ends) = batch[bi];
                        sc.spawn(move || {
                            let mut lines = Vec::with_capacity(ends.len());
                            let mut s = 0usize;
                            for &e in ends { lines.push(&buf[s..e]); s = e; }
                            let (b, st) = compress_block_auto(&lines);
                            slot[0] = Some((b, st, buf.len()));
                        });
                    }
                });
            }
            for r in results {
                let (b, st, rlen) = r.unwrap();
                writer.write_all(&(b.len() as u32).to_le_bytes()).map_err(|e| e.to_string())?;
                writer.write_all(&(rlen as u32).to_le_bytes()).map_err(|e| e.to_string())?;
                writer.write_all(&b).map_err(|e| e.to_string())?;
                comp_bytes += 8 + b.len() as u64;
                total_blocks += 1;
                tot_schemas += st.n_schemas;
                tot_raw_lines += st.n_raw_lines;
                avg_hdr += st.hdr_toks;
            }
        }
    }

    // Stream end sentinel + footer
    writer.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
    writer.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
    writer.write_all(&total_raw.to_le_bytes()).map_err(|e| e.to_string())?;
    writer.write_all(&total_blocks.to_le_bytes()).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    comp_bytes += 20;

    let dt = t0.elapsed().as_secs_f64().max(1e-6);
    if verbose {
        let nb = (total_blocks as usize).max(1) as f64;
        let cov = 100.0 * (1.0 - (tot_raw_lines as f64) / (total_lines.max(1) as f64));
        let msg = format!("  [laclog] lines={} blocks={} threads={} hdr_toks={:.1} schemas/blk={:.1} body_cov={:.2}%",
            total_lines, total_blocks, n_threads.min((total_blocks as usize).max(1)), avg_hdr as f64 / nb, tot_schemas as f64 / nb, cov);
        if is_stdout { eprintln!("{}", msg); } else { println!("{}", msg); }
    }
    Ok((total_raw, comp_bytes, sha.finalize_hex(), dt))
}

fn decompress_file_streaming(in_path: &str, out_path: Option<&str>) -> Result<(u64, String, f64), String> {
    let in_src: Box<dyn Read> = if in_path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(File::open(in_path).map_err(|e| format!("Open failed: {}", e))?)
    };
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, in_src);
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).map_err(|_| "Truncated LACL header".to_string())?;
    if &hdr[0..4] != MAGIC { return Err("Invalid LACL magic".into()); }
    if hdr[4] != VERSION { return Err(format!("Unsupported LACL version {}", hdr[4])); }

    let mut writer: Option<BufWriter<Box<dyn Write>>> = match out_path {
        Some("-") => Some(BufWriter::with_capacity(4 * 1024 * 1024, Box::new(std::io::stdout()))),
        Some(p) => Some(BufWriter::with_capacity(4 * 1024 * 1024, Box::new(File::create(p).map_err(|e| e.to_string())?))),
        None => None,
    };
    let n_threads = thread::available_parallelism().map(|v| v.get()).unwrap_or(1).min(16);
    let mut sha = Sha256::new();
    let mut total_dec = 0u64;
    let mut total_blocks = 0u32;

    let t0 = Instant::now();
    let mut eof_sentinel = false;
    while !eof_sentinel {
        let mut batch: Vec<(Vec<u8>, usize)> = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let mut bh = [0u8; 8];
            reader.read_exact(&mut bh).map_err(|_| "Truncated block header".to_string())?;
            let cl = u32::from_le_bytes(bh[0..4].try_into().unwrap()) as usize;
            let rl = u32::from_le_bytes(bh[4..8].try_into().unwrap()) as usize;
            if cl == 0 && rl == 0 { eof_sentinel = true; break; }
            let mut payload = vec![0u8; cl];
            reader.read_exact(&mut payload).map_err(|_| "Truncated block payload".to_string())?;
            batch.push((payload, rl));
        }
        if batch.is_empty() { break; }
        let nb = batch.len();
        let mut dec_parts: Vec<Result<Vec<u8>, String>> = (0..nb).map(|_| Ok(Vec::new())).collect();
        if nb == 1 || n_threads <= 1 {
            dec_parts[0] = decompress_block_bytes(&batch[0].0, batch[0].1);
        } else {
            thread::scope(|sc| {
                let mut rem = dec_parts.as_mut_slice();
                for bi in 0..nb {
                    let (slot, rest) = rem.split_at_mut(1);
                    rem = rest;
                    let (ref blk, rl) = batch[bi];
                    sc.spawn(move || { slot[0] = decompress_block_bytes(blk, rl); });
                }
            });
        }
        for part in dec_parts {
            let bytes = part?;
            sha.update(&bytes);
            if let Some(ref mut w) = writer { w.write_all(&bytes).map_err(|e| e.to_string())?; }
            total_dec += bytes.len() as u64;
            total_blocks += 1;
        }
    }
    let mut foot = [0u8; 12];
    reader.read_exact(&mut foot).map_err(|_| "Truncated LACL footer".to_string())?;
    let expected_len = u64::from_le_bytes(foot[0..8].try_into().unwrap());
    let expected_blks = u32::from_le_bytes(foot[8..12].try_into().unwrap());
    if let Some(ref mut w) = writer { w.flush().map_err(|e| e.to_string())?; }
    if total_dec != expected_len || total_blocks != expected_blks {
        return Err(format!("Size/block mismatch: got {} B ({} blks) expected {} B ({} blks)",
            total_dec, total_blocks, expected_len, expected_blks));
    }
    let dt = t0.elapsed().as_secs_f64().max(1e-6);
    Ok((total_dec, sha.finalize_hex(), dt))
}

struct GrepSummary {
    matches: usize,
    blks_pruned: usize,
    blks_total: usize,
    schemas_pruned: usize,
    schemas_total: usize,
    samples: Vec<Vec<u8>>,
}

fn grep_file_streaming(in_path: &str, pat: &[u8], count_only: bool) -> Result<GrepSummary, String> {
    let in_f = File::open(in_path).map_err(|e| format!("Open archive failed: {}", e))?;
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, in_f);
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).map_err(|_| "Truncated LACL header".to_string())?;
    if &hdr[0..4] != MAGIC { return Err("Invalid LACL magic".into()); }
    if hdr[4] != VERSION { return Err(format!("Unsupported LACL version {}", hdr[4])); }

    let n_threads = thread::available_parallelism().map(|v| v.get()).unwrap_or(1).min(16);
    let mut sum = GrepSummary {
        matches: 0, blks_pruned: 0, blks_total: 0,
        schemas_pruned: 0, schemas_total: 0, samples: Vec::new(),
    };

    let mut eof_sentinel = false;
    while !eof_sentinel {
        let mut batch: Vec<(Vec<u8>, usize)> = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let mut bh = [0u8; 8];
            reader.read_exact(&mut bh).map_err(|_| "Truncated block header".to_string())?;
            let cl = u32::from_le_bytes(bh[0..4].try_into().unwrap()) as usize;
            let rl = u32::from_le_bytes(bh[4..8].try_into().unwrap()) as usize;
            if cl == 0 && rl == 0 { eof_sentinel = true; break; }
            let mut payload = vec![0u8; cl];
            reader.read_exact(&mut payload).map_err(|_| "Truncated block payload".to_string())?;
            batch.push((payload, rl));
        }
        if batch.is_empty() { break; }
        let nb = batch.len();
        let mut parts: Vec<Result<GrepBlockResult, String>> = (0..nb).map(|_| Ok(GrepBlockResult {
            matches: 0, blk_pruned: false, schemas_total: 0, schemas_pruned: 0, samples: Vec::new(),
        })).collect();
        if nb == 1 || n_threads <= 1 {
            parts[0] = grep_block(&batch[0].0, batch[0].1, pat, count_only);
        } else {
            thread::scope(|sc| {
                let mut rem = parts.as_mut_slice();
                for bi in 0..nb {
                    let (slot, rest) = rem.split_at_mut(1);
                    rem = rest;
                    let (ref blk, rl) = batch[bi];
                    sc.spawn(move || { slot[0] = grep_block(blk, rl, pat, count_only); });
                }
            });
        }
        for p in parts {
            let r = p?;
            sum.blks_total += 1;
            sum.matches += r.matches;
            if r.blk_pruned { sum.blks_pruned += 1; }
            sum.schemas_pruned += r.schemas_pruned;
            sum.schemas_total += r.schemas_total;
            for s in r.samples { if sum.samples.len() < 3 { sum.samples.push(s); } }
        }
    }
    Ok(sum)
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    let mut args: Vec<String> = Vec::with_capacity(raw_args.len());
    for (idx, a) in raw_args.into_iter().enumerate() {
        if idx > 0 {
            match a.as_str() {
                "--raw-lz" => { OPT_RAW_LZ.store(true, Ordering::Relaxed); continue; }
                "--no-hms" => { OPT_USE_HMS.store(false, Ordering::Relaxed); continue; }
                "--no-subsplit" => { OPT_USE_SUBSPLIT.store(false, Ordering::Relaxed); continue; }
                "--no-pools" => { OPT_USE_POOLS.store(false, Ordering::Relaxed); continue; }
                "--no-keyed" => { OPT_USE_KEYED.store(false, Ordering::Relaxed); continue; }
                "--fast" => { OPT_FAST_LZ.store(true, Ordering::Relaxed); continue; }
                "--max" => { OPT_FAST_LZ.store(false, Ordering::Relaxed); continue; }
                _ => {}
            }
        }
        args.push(a);
    }
    if args.len() < 3 {
        println!("Usage:\n  laclog [--fast|--max] c <in|-> <out.lacl|->\n  laclog d <in.lacl|-> <out|->\n  laclog grep <pattern> <archive.lacl>\n  laclog count <pattern> <archive.lacl>\n  laclog [--fast|--max|--raw-lz|--no-hms|--no-subsplit|--no-pools|--no-keyed] bench <file1> [file2 ...]");
        return;
    }
    match args[1].as_str() {
        "c" if args.len() >= 4 => {
            let (raw_n, comp_n, _sha, dt) = compress_file_streaming(&args[2], &args[3], true).expect("Compress failed");
            let msg = format!("Compressed {} -> {} B ({:.2}x, {:.4} bpc) in {:.2}s ({:.1} MB/s)",
                raw_n, comp_n, raw_n as f64 / comp_n.max(1) as f64,
                comp_n as f64 * 8.0 / raw_n.max(1) as f64, dt, raw_n as f64 / 1e6 / dt);
            if args[3] == "-" { eprintln!("{}", msg); } else { println!("{}", msg); }
        }
        "d" if args.len() >= 4 => {
            let comp_n = if args[2] == "-" { 0 } else { std::fs::metadata(&args[2]).map(|m| m.len()).unwrap_or(0) };
            let (dec_n, sha, dt) = decompress_file_streaming(&args[2], Some(&args[3])).expect("Decompress failed");
            let msg = format!("Decompressed {} -> {} B in {:.2}s ({:.1} MB/s) | SHA256={}",
                comp_n, dec_n, dt, dec_n as f64 / 1e6 / dt, sha);
            if args[3] == "-" { eprintln!("{}", msg); } else { println!("{}", msg); }
        }
        "grep" | "count" if args.len() >= 4 => {
            let count_only = args[1] == "count";
            let pat = args[2].as_bytes();
            let t0 = Instant::now();
            let r = grep_file_streaming(&args[3], pat, count_only).expect("Search failed");
            let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!("{} '{}' in {}: {} matches in {:.2} ms | pruned {}/{} blocks, {}/{} schemas ({:.1}%)",
                if count_only { "COUNT" } else { "GREP" },
                args[2], args[3], r.matches, dt_ms, r.blks_pruned, r.blks_total,
                r.schemas_pruned, r.schemas_total,
                100.0 * r.schemas_pruned as f64 / r.schemas_total.max(1) as f64);
            if !count_only {
                for s in r.samples { print!("  > {}", String::from_utf8_lossy(&s)); }
            }
        }
        "bench" => {
            let mut tot_raw = 0u64;
            let mut tot_comp = 0u64;
            let mut tot_dt_c = 0.0f64;
            let mut tot_dt_d = 0.0f64;
            println!("============================================================================================");
            println!("laclog v1.0.0 — streaming multi-core benchmark");
            println!("============================================================================================");
            for path in &args[2..] {
                let tmp_lacl = format!("{}.bench.tmp.lacl", path);
                let (n, c, sha_in, dt_c) = compress_file_streaming(path, &tmp_lacl, true).expect("Compress failed");
                let (dec_n, sha_out, dt_d) = decompress_file_streaming(&tmp_lacl, None).expect("Decompress failed");
                let _ = std::fs::remove_file(&tmp_lacl);
                let pass = dec_n == n && sha_in == sha_out;
                tot_raw += n; tot_comp += c; tot_dt_c += dt_c; tot_dt_d += dt_d;
                println!("FILE: {path}");
                println!("  Raw {:>11} B -> laclog {:>10} B | CR={:>6.2}x ({:.4} bpc) | C={:.2}s ({:.1} MB/s) | D={:.2}s ({:.1} MB/s) | SHA256={}",
                    n, c, n as f64 / c.max(1) as f64, c as f64 * 8.0 / n.max(1) as f64,
                    dt_c, n as f64 / 1e6 / dt_c, dt_d, n as f64 / 1e6 / dt_d,
                    if pass { "PASS" } else { "FAIL!" });
                if !pass { std::process::exit(1); }
            }
            println!("--------------------------------------------------------------------------------------------");
            println!("TOTAL: {:>11} B -> {:>10} B | CR={:>6.2}x ({:.4} bpc) | C={:.2}s ({:.1} MB/s) | D={:.2}s ({:.1} MB/s)",
                tot_raw, tot_comp, tot_raw as f64 / tot_comp.max(1) as f64,
                tot_comp as f64 * 8.0 / tot_raw.max(1) as f64,
                tot_dt_c, tot_raw as f64 / 1e6 / tot_dt_c, tot_dt_d, tot_raw as f64 / 1e6 / tot_dt_d);
        }
        _ => println!("Unknown command."),
    }
}
