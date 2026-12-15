//! Proximity-based room normalization and nearest-room inference matching `proximity_room.py`.

use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;

const PRESERVE_SHI_SUFFIXES: [&str; 5] = ["浴室", "画室", "琴室", "茶室", "暗室"];
const PROXY_MIN_VOTE_RSSI: f64 = -88.0;

#[derive(Debug, Clone, Serialize)]
pub struct PeerRoomSample {
    pub key: String,
    pub room: String,
    pub proxy_rssi: Vec<(String, f64)>,
}

fn is_valid_mac_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    let hex_cnt = bytes.iter().filter(|b| b.is_ascii_hexdigit()).count();
    if hex_cnt != 12 {
        return false;
    }
    // Check either 12 continuous hex chars or 6 pairs separated by : or -
    if bytes.len() == 12 {
        return bytes.iter().all(|b| b.is_ascii_hexdigit());
    }
    if bytes.len() == 17 {
        for i in 0..6 {
            let base = i * 3;
            if !bytes[base].is_ascii_hexdigit() || !bytes[base + 1].is_ascii_hexdigit() {
                return false;
            }
            if i < 5 && bytes[base + 2] != b':' && bytes[base + 2] != b'-' {
                return false;
            }
        }
        return true;
    }
    false
}

pub fn normalize_proxy_key(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if is_valid_mac_str(s) {
        let hex12: String = s
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if hex12.len() == 12 {
            return format!(
                "{}:{}:{}:{}:{}:{}",
                &hex12[0..2],
                &hex12[2..4],
                &hex12[4..6],
                &hex12[6..8],
                &hex12[8..10],
                &hex12[10..12]
            );
        }
    }
    s.to_ascii_lowercase()
}

pub fn normalize_room_key(name: &str) -> String {
    let trimmed = name.trim().to_lowercase();
    let mut s = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_whitespace()
            || matches!(
                ch,
                '_' | '-' | '·' | '・' | '/' | '\\' | '(' | ')' | '（' | '）'
            )
        {
            continue;
        }
        s.push(ch);
    }
    for suffix in ["房间", "room"] {
        if s.chars().count() > suffix.chars().count() && s.ends_with(suffix) {
            let keep_len = s.len() - suffix.len();
            s.truncate(keep_len);
            break;
        }
    }
    if s.chars().count() >= 3
        && s.ends_with('室')
        && !PRESERVE_SHI_SUFFIXES.iter().any(|suf| s.ends_with(suf))
    {
        let keep_len = s.len() - '室'.len_utf8();
        s.truncate(keep_len);
    }
    s
}

pub fn canonicalize_room_name(candidate: &str, known_rooms: &[String]) -> String {
    let cand: String = candidate.trim().chars().take(64).collect();
    if cand.is_empty() {
        return String::new();
    }
    let rooms: Vec<String> = known_rooms
        .iter()
        .map(|r| r.trim().chars().take(64).collect::<String>())
        .filter(|r| !r.is_empty())
        .collect();
    let cand_cf = cand.to_lowercase();
    for r in &rooms {
        if r.to_lowercase() == cand_cf {
            return r.clone();
        }
    }
    let cand_key = normalize_room_key(&cand);
    if !cand_key.is_empty() {
        for r in &rooms {
            if normalize_room_key(r) == cand_key {
                return r.clone();
            }
        }
    }
    cand
}

fn best_proxy_hit(scores: &[(String, f64)]) -> Option<(&str, f64)> {
    let mut best: Option<(&str, f64)> = None;
    for (k, v) in scores {
        let ks = k.trim();
        if ks.is_empty() || !v.is_finite() {
            continue;
        }
        if best.is_none_or(|(_, bv)| *v > bv) {
            best = Some((ks, *v));
        }
    }
    best
}

fn vote_room_from_peers(
    target_key: &str,
    receiver_key: &str,
    target_rssi: f64,
    peers: &[PeerRoomSample],
) -> String {
    if target_rssi < PROXY_MIN_VOTE_RSSI {
        return String::new();
    }
    let norm_recv = normalize_proxy_key(receiver_key);
    let mut votes: FxHashMap<String, f64> = FxHashMap::default();
    for peer in peers {
        if peer.room.is_empty()
            || (!target_key.is_empty() && peer.key == target_key)
            || peer.proxy_rssi.is_empty()
        {
            continue;
        }
        let Some((bk, bv)) = best_proxy_hit(&peer.proxy_rssi) else {
            continue;
        };
        if bv < PROXY_MIN_VOTE_RSSI {
            continue;
        }
        if bk != receiver_key && normalize_proxy_key(bk) != norm_recv {
            continue;
        }
        let weight = 1.0 / (1.0 + (bv - target_rssi).abs() / 8.0);
        *votes.entry(peer.room.clone()).or_insert(0.0) += weight;
    }
    votes
        .into_iter()
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(r, _)| r)
        .unwrap_or_default()
}

pub fn infer_proxy_room_from_peers(
    proxy_aliases: &[String],
    peers: &[PeerRoomSample],
    forward_hits: &[(String, f64)],
    known_rooms: &[String],
) -> Option<(String, String)> {
    let aliases: FxHashSet<String> = proxy_aliases
        .iter()
        .map(|s| normalize_proxy_key(s))
        .filter(|s| !s.is_empty())
        .collect();
    if aliases.is_empty() {
        return None;
    }

    let mut canon_display: FxHashMap<String, String> = FxHashMap::default();
    let mut room_key_and_label = |raw_room: &str| -> (String, String) {
        let cleaned = raw_room.trim();
        if cleaned.is_empty() {
            return (String::new(), String::new());
        }
        let canon = {
            let c = canonicalize_room_name(cleaned, known_rooms);
            if c.is_empty() { cleaned.to_string() } else { c }
        };
        let rkey = normalize_room_key(&canon);
        if !rkey.is_empty() {
            canon_display.entry(rkey.clone()).or_insert_with(|| canon.clone());
        }
        let disp = canon_display.get(&rkey).cloned().unwrap_or(canon);
        (rkey, disp)
    };

    let mut best_fwd_rkey = String::new();
    let mut best_fwd_rssi = -999.0f64;
    for (f_room, fr) in forward_hits {
        let (rkey, _) = room_key_and_label(f_room);
        if rkey.is_empty() || !fr.is_finite() {
            continue;
        }
        if *fr >= PROXY_MIN_VOTE_RSSI && *fr > best_fwd_rssi {
            best_fwd_rkey = rkey;
            best_fwd_rssi = *fr;
        }
    }

    let mut room_scores: FxHashMap<String, f64> = FxHashMap::default();
    let mut room_best_rssi: FxHashMap<String, f64> = FxHashMap::default();
    for peer in peers {
        let (peer_rkey, _) = room_key_and_label(&peer.room);
        if peer_rkey.is_empty() || peer.proxy_rssi.is_empty() {
            continue;
        }
        let mut my_rssi: Option<f64> = None;
        let mut other_rssi: Vec<f64> = Vec::new();
        for (pk, v) in &peer.proxy_rssi {
            if !v.is_finite() {
                continue;
            }
            let npk = normalize_proxy_key(pk);
            if aliases.contains(&npk) {
                if my_rssi.is_none_or(|cur| *v > cur) {
                    my_rssi = Some(*v);
                }
            } else if npk != "local" && npk != "ha_bluetooth" && !npk.starts_with("router_ble:") {
                other_rssi.push(*v);
            }
        }
        let Some(mr) = my_rssi else {
            continue;
        };
        if mr < PROXY_MIN_VOTE_RSSI {
            continue;
        }
        let mut w = 10.0f64.powf((mr + 90.0) / 15.0);
        if let Some(&max_other) = other_rssi.iter().max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal)) {
            if mr >= max_other - 1.5 {
                w *= 2.5;
            } else if (max_other - mr) >= 8.0 {
                w *= 0.2;
            }
        }
        *room_scores.entry(peer_rkey.clone()).or_insert(0.0) += w;
        let prev_r = room_best_rssi.get(&peer_rkey).copied();
        if prev_r.is_none_or(|p| mr > p) {
            room_best_rssi.insert(peer_rkey, mr);
        }
    }

    let mut chosen_rkey = String::new();
    let mut chosen_why = String::new();
    if !room_scores.is_empty() {
        let mut ranked: Vec<(String, f64)> = room_scores.into_iter().collect();
        ranked.sort_by(|a, b| {
            let ba = (b.1, room_best_rssi.get(&b.0).copied().unwrap_or(-999.0), b.0.as_str());
            let aa = (a.1, room_best_rssi.get(&a.0).copied().unwrap_or(-999.0), a.0.as_str());
            ba.partial_cmp(&aa).unwrap_or(std::cmp::Ordering::Equal)
        });
        let (top_rkey, top_score) = &ranked[0];
        let top_best = room_best_rssi.get(top_rkey).copied().unwrap_or(-999.0);
        let second_score = ranked.get(1).map(|x| x.1).unwrap_or(0.0);
        let tied = ranked.len() > 1 && (top_score - second_score).abs() <= 1e-12f64.max(1e-9 * top_score.abs().max(second_score.abs()));
        let confident = !tied
            && (top_best >= -72.0
                || (ranked.len() == 1 && top_best >= -84.0)
                || (second_score > 0.0 && *top_score >= second_score * 1.2 && top_best >= -82.0));
        if confident {
            chosen_rkey = top_rkey.clone();
            chosen_why = format!("reverse_triangulation ({top_best:.0} dBm)");
        }
    }

    if !best_fwd_rkey.is_empty() {
        let cur_best = room_best_rssi.get(&chosen_rkey).copied().unwrap_or(-999.0);
        if chosen_rkey.is_empty() || best_fwd_rssi >= cur_best + 6.0 {
            chosen_rkey = best_fwd_rkey;
            chosen_why = format!("forward_proxy ({best_fwd_rssi:.0} dBm)");
        }
    }

    if chosen_rkey.is_empty() {
        return None;
    }
    let disp = canon_display.get(&chosen_rkey).cloned().unwrap_or(chosen_rkey);
    let canon = canonicalize_room_name(&disp, known_rooms);
    Some((if canon.is_empty() { disp } else { canon }, chosen_why))
}

pub fn infer_nearest_room(
    target_key: &str,
    proxy_scores: &[(String, f64)],
    proxy_rooms: &[(String, String)],
    peers: &[PeerRoomSample],
    known_rooms: &[String],
) -> Option<(String, String)> {
    if proxy_scores.is_empty() {
        return None;
    }
    let mut remote: Vec<(String, f64)> = Vec::new();
    let mut local: Vec<(String, f64)> = Vec::new();
    for (raw_k, v) in proxy_scores {
        let k = raw_k.trim();
        if k.is_empty() || !v.is_finite() {
            continue;
        }
        if k == "local" || k == "ha_bluetooth" {
            local.push((k.to_string(), *v));
        } else {
            remote.push((k.to_string(), *v));
        }
    }

    let mut exact_rooms: FxHashMap<&str, &str> = FxHashMap::default();
    let mut norm_rooms: FxHashMap<String, String> = FxHashMap::default();
    for (pk, rname) in proxy_rooms {
        let rn = rname.trim();
        if !rn.is_empty() {
            exact_rooms.insert(pk.as_str(), rn);
            norm_rooms.entry(normalize_proxy_key(pk)).or_insert_with(|| rn.to_string());
        }
    }

    let mut chosen_room = String::new();
    let mut chosen_why = String::new();

    if let Some((best_p, best_rssi)) = remote
        .iter()
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    {
        let direct = exact_rooms
            .get(best_p.as_str())
            .copied()
            .or_else(|| norm_rooms.get(&normalize_proxy_key(best_p)).map(|s| s.as_str()))
            .unwrap_or("");
        if !direct.is_empty() {
            chosen_room = direct.to_string();
            chosen_why = format!("proxy:{best_p} ({best_rssi:.0} dBm)");
        } else {
            let voted = vote_room_from_peers(target_key, best_p, *best_rssi, peers);
            if !voted.is_empty() {
                chosen_room = voted;
                chosen_why = format!("nearby@{best_p} ({best_rssi:.0} dBm)");
            }
        }
    } else if let Some((loc_k, loc_rssi)) = local
        .iter()
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    {
        let voted = vote_room_from_peers(target_key, loc_k, *loc_rssi, peers);
        if !voted.is_empty() {
            chosen_room = voted;
            chosen_why = format!("nearby@{loc_k} ({loc_rssi:.0} dBm)");
        }
    }

    if chosen_room.is_empty() {
        return None;
    }
    let canon = canonicalize_room_name(&chosen_room, known_rooms);
    Some((if canon.is_empty() { chosen_room } else { canon }, chosen_why))
}
