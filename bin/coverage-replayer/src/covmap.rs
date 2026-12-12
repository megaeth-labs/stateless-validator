//! In-process LLVM coverage-map loader and live counter evaluator.
#![cfg_attr(not(all(coverage_replayer_instrumented, target_os = "linux")), allow(dead_code))]
use std::{
    cmp::Reverse,
    io::Read,
    path::{Path, PathBuf},
};

use eyre::{Result, bail, ensure};
use flate2::read::ZlibDecoder;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::llvm::{ItemKind, ensure_every_root_matched, item_id, root_label};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counter {
    Zero,
    Ref(u32),
    Sub(u32),
    Add(u32),
}
impl Counter {
    fn decode(v: u64) -> Self {
        let id = (v >> 2) as u32;
        match v & 3 {
            0 => Self::Zero,
            1 => Self::Ref(id),
            2 => Self::Sub(id),
            _ => Self::Add(id),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RegionKind {
    Code = 0,
    Expansion = 1,
    Skipped = 2,
    Gap = 3,
}
struct FuncEntry {
    slices: Vec<(*const u64, usize)>,
    num_counters: usize,
    c_off: u32,
    e_off: u32,
    exprs: Vec<(Counter, Counter)>,
    touched_files: Vec<u32>,
}
// SAFETY: `CovMap` lives exclusively inside the single-threaded resident worker process.
unsafe impl Send for FuncEntry {}
type CombinedSpan = (u32, u32, u32, u32, RegionKind, u64, u32, u32);
type RawReg = (u32, u32, u32, u32, RegionKind, u32, Counter);
type BranchRec = (u64, u64, u32, Counter, Counter);
struct ScopedFile {
    spans: Vec<CombinedSpan>,
    contribs: Vec<(u32, Counter)>,
    branches: Vec<BranchRec>,
}
#[derive(Clone, Copy)]
struct ActiveRegion(u32, u32, u64, RegionKind);
// flags: bit 0 = has_count, bit 1 = is_entry, bit 2 = is_gap
#[derive(Clone, Copy)]
struct Segment(u32, u32, u64, u8, u64);
pub struct CovMap {
    funcs: Vec<FuncEntry>,
    files: Vec<ScopedFile>,
    func_active: Vec<bool>,
    counters_buf: Vec<u64>,
    exprs_buf: Vec<i64>,
    expr_done: Vec<u8>,
    file_dirty: Vec<bool>,
    dirty_files: Vec<u32>,
    active: Vec<ActiveRegion>,
    segs: Vec<Segment>,
}
impl CovMap {
    #[cfg(all(coverage_replayer_instrumented, target_os = "linux"))]
    pub fn load(exe: &Path, source_dirs: &[PathBuf]) -> Result<Option<Self>> {
        let elf = std::fs::read(exe)?;
        let (Some(cm), Some(cf)) =
            (read_elf_section(&elf, "__llvm_covmap"), read_elf_section(&elf, "__llvm_covfun"))
        else {
            return Ok(None);
        };
        let Some(live) = build_live_counter_map()? else { return Ok(None) };
        Ok(Some(Self::from_sections(cm, cf, &live, source_dirs)?))
    }
    #[cfg(not(all(coverage_replayer_instrumented, target_os = "linux")))]
    pub fn load(_exe: &Path, _source_dirs: &[PathBuf]) -> Result<Option<Self>> {
        Ok(None)
    }
    fn from_sections(
        cm_sec: &[u8],
        cf_sec: &[u8],
        live: &FxHashMap<(u64, u64), Vec<(*const u64, usize)>>,
        source_dirs: &[PathBuf],
    ) -> Result<Self> {
        let (tus, spaths, fulls) = parse_covmap(cm_sec, source_dirs)?;
        ensure_every_root_matched(
            &fulls.iter().map(String::as_str).collect::<Vec<_>>(),
            source_dirs,
        )?;
        let nf = spaths.len();
        let (mut funcs, mut seen) = (Vec::new(), FxHashSet::default());
        let mut raw_regs: Vec<Vec<RawReg>> = vec![Vec::new(); nf];
        let mut f_br: Vec<Vec<BranchRec>> = vec![Vec::new(); nf];
        let (mut pos, mut tot_c, mut tot_e) = (0usize, 0usize, 0usize);
        while pos + 28 <= cf_sec.len() {
            let (nref, dsz, fhash, fref) = (
                le_u64(cf_sec, pos),
                le_u32(cf_sec, pos + 8) as usize,
                le_u64(cf_sec, pos + 12),
                le_u64(cf_sec, pos + 20),
            );
            pos += 28;
            ensure!(pos + dsz <= cf_sec.len(), "truncated __llvm_covfun record");
            let md = &cf_sec[pos..pos + dsz];
            pos = (pos + dsz + 7) & !7;
            if !seen.insert((nref, fhash)) {
                continue;
            }
            let Some(tu) = tus.get(&fref) else { continue };
            let mut p = 0usize;
            let nfids = read_uleb(md, &mut p)? as usize;
            let fids: Vec<_> = (0..nfids)
                .map(|_| Ok(tu.get(read_uleb(md, &mut p)? as usize).copied().flatten()))
                .collect::<Result<_>>()?;
            if !fids.iter().any(Option::is_some) {
                continue;
            }
            let nexpr = read_uleb(md, &mut p)? as usize;
            let (mut exprs, mut max_cid) = (Vec::with_capacity(nexpr), 0usize);
            let mut track = |c: Counter| {
                if let Counter::Ref(id) = c {
                    max_cid = max_cid.max(id as usize + 1);
                }
            };
            for _ in 0..nexpr {
                let (l, r) = (
                    Counter::decode(read_uleb(md, &mut p)?),
                    Counter::decode(read_uleb(md, &mut p)?),
                );
                track(l);
                track(r);
                exprs.push((l, r));
            }
            let (fi, mut touched) = (funcs.len() as u32, Vec::new());
            for sf_opt in fids {
                let (nreg, mut prev_line) = (read_uleb(md, &mut p)? as usize, 0u32);
                for _ in 0..nreg {
                    let val = read_uleb(md, &mut p)?;
                    let (mut br, mut reg) = (None, None);
                    if (val & 3) == 0 && (val >> 2) != 0 {
                        let ps = val >> 2;
                        if (ps & 1) != 0 {
                            reg = Some((RegionKind::Expansion, Counter::Zero));
                        } else {
                            match (ps >> 1) & 7 {
                                0 => reg = Some((RegionKind::Code, Counter::Zero)),
                                2 => reg = Some((RegionKind::Skipped, Counter::Zero)),
                                3 => {
                                    let c = Counter::decode(read_uleb(md, &mut p)?);
                                    track(c);
                                    reg = Some((RegionKind::Gap, c));
                                }
                                k @ (4 | 6) => {
                                    let (c1, c2) = (
                                        Counter::decode(read_uleb(md, &mut p)?),
                                        Counter::decode(read_uleb(md, &mut p)?),
                                    );
                                    if k == 6 {
                                        for _ in 0..3 {
                                            read_uleb(md, &mut p)?;
                                        }
                                    }
                                    track(c1);
                                    track(c2);
                                    br = Some((c1, c2));
                                }
                                5 => {
                                    let _ = (read_uleb(md, &mut p)?, read_uleb(md, &mut p)?);
                                }
                                other => bail!("unsupported LLVM coverage region kind {other}"),
                            }
                        }
                    } else {
                        let c = Counter::decode(val);
                        track(c);
                        reg = Some((RegionKind::Code, c));
                    }
                    let ls = prev_line.wrapping_add(read_uleb(md, &mut p)? as u32);
                    let cs = read_uleb(md, &mut p)? as u32;
                    let le = ls.wrapping_add(read_uleb(md, &mut p)? as u32);
                    let ce = read_uleb(md, &mut p)? as u32;
                    prev_line = ls;
                    if let Some(si) = sf_opt {
                        if !touched.contains(&(si as u32)) {
                            touched.push(si as u32);
                        }
                        if let Some((tc, fc)) = br {
                            let sp = [ls, cs, le, ce];
                            f_br[si].push((
                                item_id(ItemKind::BranchTrue, &spaths[si], sp),
                                item_id(ItemKind::BranchFalse, &spaths[si], sp),
                                fi,
                                tc,
                                fc,
                            ));
                        } else if let Some((kind, ctr)) = reg {
                            raw_regs[si].push((ls, cs, le, ce, kind, fi, ctr));
                        }
                    }
                }
            }
            ensure!(p == md.len(), "trailing bytes in __llvm_covfun record");
            let slices = live.get(&(nref, fhash)).cloned().unwrap_or_default();
            let nc = max_cid.max(slices.iter().map(|&(_, n)| n).max().unwrap_or(0));
            let (c_off, e_off) = (tot_c as u32, tot_e as u32);
            (tot_c, tot_e) = (tot_c + nc, tot_e + exprs.len());
            funcs.push(FuncEntry {
                slices,
                num_counters: nc,
                c_off,
                e_off,
                exprs,
                touched_files: touched,
            });
        }
        let files = raw_regs
            .into_iter()
            .zip(f_br)
            .enumerate()
            .map(|(si, (mut regs, branches))| {
                regs.sort_by_key(|r| (r.0, r.1, Reverse(r.2), Reverse(r.3), r.4));
                let (mut spans, mut contribs): (Vec<CombinedSpan>, Vec<(u32, Counter)>) =
                    (Vec::new(), Vec::new());
                for (ls, cs, le, ce, kind, fi, ctr) in regs {
                    if let Some(last) = spans.last_mut() &&
                        (last.0, last.1, last.2, last.3, last.4) == (ls, cs, le, ce, kind)
                    {
                        contribs.push((fi, ctr));
                        last.7 = contribs.len() as u32;
                    } else {
                        let c0 = contribs.len() as u32;
                        contribs.push((fi, ctr));
                        spans.push((
                            ls,
                            cs,
                            le,
                            ce,
                            kind,
                            item_id(ItemKind::Region, &spaths[si], [ls, cs, 0, 0]),
                            c0,
                            contribs.len() as u32,
                        ));
                    }
                }
                ScopedFile { spans, contribs, branches }
            })
            .collect();
        let nfuncs = funcs.len();
        Ok(Self {
            funcs,
            files,
            func_active: vec![false; nfuncs],
            counters_buf: vec![0; tot_c],
            exprs_buf: vec![0; tot_e],
            expr_done: vec![0; tot_e],
            file_dirty: vec![false; nf],
            dirty_files: Vec::with_capacity(64),
            active: Vec::with_capacity(32),
            segs: Vec::with_capacity(2048),
        })
    }
    pub fn evaluate(&mut self) -> Vec<u64> {
        self.dirty_files.clear();
        for (fi, f) in self.funcs.iter().enumerate() {
            let any = f
                .slices
                .iter()
                .any(|&(p, l)| unsafe { std::slice::from_raw_parts(p, l) }.iter().any(|&v| v != 0));
            self.func_active[fi] = any;
            if !any {
                continue;
            }
            let dst = &mut self.counters_buf[f.c_off as usize..f.c_off as usize + f.num_counters];
            if let &[(p, l)] = f.slices.as_slice() {
                let src = unsafe { std::slice::from_raw_parts(p, l) };
                let n = dst.len().min(src.len());
                dst[..n].copy_from_slice(&src[..n]);
                dst[n..].fill(0);
            } else {
                dst.fill(0);
                for &(p, l) in &f.slices {
                    for (d, &s) in dst.iter_mut().zip(unsafe { std::slice::from_raw_parts(p, l) }) {
                        *d = d.saturating_add(s);
                    }
                }
            }
            self.expr_done[f.e_off as usize..f.e_off as usize + f.exprs.len()].fill(0);
            for &sf in &f.touched_files {
                if !self.file_dirty[sf as usize] {
                    self.file_dirty[sf as usize] = true;
                    self.dirty_files.push(sf);
                }
            }
        }
        let mut out = Vec::with_capacity(2048);
        for i in 0..self.dirty_files.len() {
            let si = self.dirty_files[i] as usize;
            self.file_dirty[si] = false;
            self.eval_file(si, &mut out);
        }
        self.dirty_files.clear();
        out.sort_unstable();
        out.dedup();
        out
    }
    fn eval_counter(&mut self, fi: usize, c: Counter) -> i64 {
        if !self.func_active[fi] {
            return 0;
        }
        match c {
            Counter::Zero => 0,
            Counter::Ref(id) => {
                let f = &self.funcs[fi];
                if (id as usize) < f.num_counters {
                    self.counters_buf[f.c_off as usize + id as usize] as i64
                } else {
                    0
                }
            }
            Counter::Add(eid) | Counter::Sub(eid) => {
                let (slot, tag) = (
                    self.funcs[fi].e_off as usize + eid as usize,
                    if matches!(c, Counter::Add(_)) { 1u8 } else { 2u8 },
                );
                if self.expr_done[slot] == tag {
                    return self.exprs_buf[slot];
                }
                let (l, r) = self.funcs[fi].exprs[eid as usize];
                let (lv, rv) = (self.eval_counter(fi, l), self.eval_counter(fi, r));
                let val = if tag == 1 { lv.saturating_add(rv) } else { lv.saturating_sub(rv) };
                (self.exprs_buf[slot], self.expr_done[slot]) = (val, tag);
                val
            }
        }
    }
    fn eval_file(&mut self, si: usize, out: &mut Vec<u64>) {
        for bi in 0..self.files[si].branches.len() {
            let (tid, fid, fi, tc, fc) = self.files[si].branches[bi];
            if !self.func_active[fi as usize] {
                continue;
            }
            if self.eval_counter(fi as usize, tc) > 0 {
                out.push(tid);
            }
            if self.eval_counter(fi as usize, fc) > 0 {
                out.push(fid);
            }
        }
        self.active.clear();
        self.segs.clear();
        for sp_i in 0..self.files[si].spans.len() {
            let (ls, cs, le, ce, kind, iid, c0, c1) = self.files[si].spans[sp_i];
            let mut count = 0u64;
            for ci in c0 as usize..c1 as usize {
                let (fi, ctr) = self.files[si].contribs[ci];
                if self.func_active[fi as usize] {
                    let v = self.eval_counter(fi as usize, ctr);
                    if v > 0 {
                        count = count.saturating_add(v as u64);
                    }
                }
            }
            pop_regions(&mut self.active, &mut self.segs, (ls, cs));
            push_active(&mut self.active, ActiveRegion(le, ce, count, kind));
            let fl = u8::from(kind != RegionKind::Skipped) |
                2 |
                (u8::from(kind == RegionKind::Gap) << 2);
            start_segment(&mut self.segs, Segment(ls, cs, count, fl, iid));
        }
        pop_regions(&mut self.active, &mut self.segs, (u32::MAX, u32::MAX));
        for &Segment(_, _, count, fl, iid) in &self.segs {
            if fl == 3 && count > 0 {
                out.push(iid);
            }
        }
    }
}
#[inline]
fn start_segment(segs: &mut Vec<Segment>, seg: Segment) {
    if segs.last().is_some_and(|l| (l.0, l.1) == (seg.0, seg.1)) {
        segs.pop();
    }
    segs.push(seg);
}
#[inline]
fn push_active(active: &mut Vec<ActiveRegion>, r: ActiveRegion) {
    active.push(r);
    let mut i = active.len() - 1;
    while i > 0 && (active[i - 1].0, active[i - 1].1) < (active[i].0, active[i].1) {
        active.swap(i - 1, i);
        i -= 1;
    }
}
#[inline]
fn pop_regions(active: &mut Vec<ActiveRegion>, segs: &mut Vec<Segment>, next: (u32, u32)) {
    while let Some(&top) = active.last() {
        let end = (top.0, top.1);
        if end > next {
            break;
        }
        while active.last().is_some_and(|a| (a.0, a.1) == end) {
            active.pop();
        }
        let (cnt, fl) = active.last().map_or((0, 0), |&p| {
            (p.2, u8::from(p.3 != RegionKind::Skipped) | (u8::from(p.3 == RegionKind::Gap) << 2))
        });
        start_segment(segs, Segment(end.0, end.1, cnt, fl, 0));
    }
}
#[cfg(all(coverage_replayer_instrumented, target_os = "linux"))]
#[repr(C)]
struct RawProfData {
    name_ref: u64,
    func_hash: u64,
    counter_ptr: i64,
    bitmap_ptr: i64,
    function_pointer: u64,
    values: u64,
    num_counters: u32,
    num_value_sites: [u16; 2],
    num_bitmap_bytes: u32,
    _pad: u32,
}
#[cfg(all(coverage_replayer_instrumented, target_os = "linux"))]
fn build_live_counter_map() -> Result<Option<FxHashMap<(u64, u64), Vec<(*const u64, usize)>>>> {
    let (db, de, lo, hi) = crate::profile_rt::live_profile_bounds();
    let (tot, st) = ((de as usize).saturating_sub(db as usize), std::mem::size_of::<RawProfData>());
    if tot == 0 || !tot.is_multiple_of(st) {
        return Ok(None);
    }
    let mut map: FxHashMap<(u64, u64), Vec<(*const u64, usize)>> =
        FxHashMap::with_capacity_and_hasher(tot / st, Default::default());
    for i in 0..tot / st {
        let addr = db as usize + i * st;
        let rec = unsafe { &*(addr as *const RawProfData) };
        if rec.num_counters == 0 {
            continue;
        }
        let ptr = addr.wrapping_add_signed(rec.counter_ptr as isize);
        let end = ptr.saturating_add(rec.num_counters as usize * 8);
        if ptr < lo as usize || end > hi as usize || !ptr.is_multiple_of(8) {
            return Ok(None);
        }
        map.entry((rec.name_ref, rec.func_hash))
            .or_default()
            .push((ptr as *const u64, rec.num_counters as usize));
    }
    Ok(Some(map))
}
fn le_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
type CovMapFiles = (FxHashMap<u64, Vec<Option<usize>>>, Vec<String>, Vec<String>);
fn parse_covmap(sec: &[u8], source_dirs: &[PathBuf]) -> Result<CovMapFiles> {
    let (mut tus, mut sidx) = (FxHashMap::default(), FxHashMap::default());
    let (mut spaths, mut fulls, mut pos) = (Vec::new(), Vec::new(), 0usize);
    while pos + 16 <= sec.len() {
        let (fsz, ver) = (le_u32(sec, pos + 4) as usize, le_u32(sec, pos + 12));
        pos += 16;
        ensure!(pos + fsz <= sec.len(), "truncated __llvm_covmap filenames");
        let fb = &sec[pos..pos + fsz];
        pos = (pos + fsz + 7) & !7;
        let (fref, mut p) = (md5_low64(fb), 0usize);
        let (nf, ulen, comp_len) = (
            read_uleb(fb, &mut p)? as usize,
            read_uleb(fb, &mut p)? as usize,
            read_uleb(fb, &mut p)? as usize,
        );
        let raw_owned: Vec<u8>;
        let raw = if comp_len > 0 {
            ensure!(p + comp_len <= fb.len(), "truncated compressed filenames");
            let mut buf = Vec::with_capacity(ulen);
            ZlibDecoder::new(&fb[p..p + comp_len]).read_to_end(&mut buf)?;
            raw_owned = buf;
            raw_owned.as_slice()
        } else {
            ensure!(p + ulen <= fb.len(), "truncated uncompressed filenames");
            &fb[p..p + ulen]
        };
        let (mut q, mut names) = (0usize, Vec::with_capacity(nf));
        for _ in 0..nf {
            let fl = read_uleb(raw, &mut q)? as usize;
            ensure!(q + fl <= raw.len(), "truncated filename string");
            names.push(std::str::from_utf8(&raw[q..q + fl])?.to_string());
            q += fl;
        }
        let cwd = (ver >= 5).then(|| names.first().cloned()).flatten();
        let mut map = Vec::with_capacity(names.len());
        for (idx, name) in names.into_iter().enumerate() {
            if ver >= 5 && idx == 0 {
                map.push(None);
                continue;
            }
            let full = match &cwd {
                Some(c) if !Path::new(&name).is_absolute() => {
                    Path::new(c).join(&name).display().to_string()
                }
                _ => name,
            };
            let sf = source_dirs.iter().find_map(|d| {
                let rel = Path::new(&root_label(d))
                    .join(Path::new(&full).strip_prefix(d).ok()?)
                    .display()
                    .to_string();
                let id = *sidx.entry(rel.clone()).or_insert_with(|| {
                    spaths.push(rel);
                    spaths.len() - 1
                });
                Some(id)
            });
            if sf.is_some() {
                fulls.push(full);
            }
            map.push(sf);
        }
        tus.insert(fref, map);
    }
    Ok((tus, spaths, fulls))
}
fn read_uleb(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let (mut val, mut sh) = (0u64, 0u32);
    loop {
        let b = *buf.get(*pos).ok_or_else(|| eyre::eyre!("unexpected EOF in ULEB128"))?;
        *pos += 1;
        val |= u64::from(b & 0x7f) << sh;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        sh += 7;
        ensure!(sh < 64, "ULEB128 overflow");
    }
}
fn read_elf_section<'a>(elf: &'a [u8], want: &str) -> Option<&'a [u8]> {
    if elf.len() < 64 || &elf[..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return None;
    }
    let u16_at = |o| Some(u16::from_le_bytes(elf.get(o..o + 2)?.try_into().ok()?) as usize);
    let u64_at = |o| Some(u64::from_le_bytes(elf.get(o..o + 8)?.try_into().ok()?) as usize);
    let (shoff, esz, shnum, sndx) = (u64_at(40)?, u16_at(58)?, u16_at(60)?, u16_at(62)?);
    let stroff = u64_at(shoff.checked_add(sndx.checked_mul(esz)?)? + 24)?;
    for i in 0..shnum {
        let off = shoff + i * esz;
        let noff = u32::from_le_bytes(elf.get(off..off + 4)?.try_into().ok()?) as usize;
        let (soff, ssz) = (u64_at(off + 24)?, u64_at(off + 32)?);
        let tail = elf.get(stroff.checked_add(noff)?..)?;
        if std::str::from_utf8(&tail[..tail.iter().position(|&b| b == 0)?]).ok() == Some(want) {
            return elf.get(soff..soff.checked_add(ssz)?);
        }
    }
    None
}
fn md5_low64(input: &[u8]) -> u64 {
    const S: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    let k: [u32; 64] =
        std::array::from_fn(|i| (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32);
    let mut msg = Vec::with_capacity((input.len() + 9).next_multiple_of(64));
    msg.extend_from_slice(input);
    msg.push(0x80);
    msg.resize((msg.len() + 8).next_multiple_of(64) - 8, 0);
    msg.extend_from_slice(&((input.len() as u64) * 8).to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfeu32, 0x1032_5476u32);
    for chunk in msg.chunks_exact(64) {
        let m: [u32; 16] = std::array::from_fn(|i| le_u32(chunk, i * 4));
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let nb = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(k[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i / 16][i % 4]),
            );
            (a, b, c, d) = (d, nb, b, c);
        }
        (a0, b0, c0, d0) =
            (a0.wrapping_add(a), b0.wrapping_add(b), c0.wrapping_add(c), d0.wrapping_add(d));
    }
    u64::from(a0) | (u64::from(b0) << 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn md5_low64_and_segment_builder_match_spec() {
        assert_eq!(
            (md5_low64(b""), md5_low64(b"abc")),
            (0x04b2_008f_d98c_1dd4, 0xb04f_d23c_9850_0190)
        );
        let (mut a, mut s) = (Vec::new(), Vec::new());
        push_active(&mut a, ActiveRegion(10, 1, 5, RegionKind::Code));
        start_segment(&mut s, Segment(1, 1, 5, 3, 11));
        push_active(&mut a, ActiveRegion(3, 1, 0, RegionKind::Code));
        start_segment(&mut s, Segment(1, 1, 0, 3, 11));
        pop_regions(&mut a, &mut s, (4, 1));
        push_active(&mut a, ActiveRegion(6, 1, 5, RegionKind::Code));
        start_segment(&mut s, Segment(4, 1, 5, 3, 22));
        pop_regions(&mut a, &mut s, (u32::MAX, u32::MAX));
        assert_eq!(
            s.iter().filter(|x| x.3 == 3 && x.2 > 0).map(|x| x.4).collect::<Vec<_>>(),
            vec![22]
        );
    }
}
