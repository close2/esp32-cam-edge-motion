// Copyright (C) 2026 Toit contributors. All rights reserved.
// Use of this source code is governed by a Zero-Clause BSD license that can be
// found in the LICENSE file.

/**
Zero-copy grayscale motion-zone detection and PSA Crypto (`SHA-256` +
`AES-128-GCM`) evidence sealing for `esp32-cam-edge-motion`.
*/

import crypto
import crypto.aes
import crypto.sha256
import encoding.hex
import encoding.json
import io

/** Per-frame motion analysis produced by $MotionGrid.analyze. */
class MotionReport:
  frame-index/int ::= ?
  mean-luma/int ::= ?
  active-zones/int ::= ?
  total-zones/int ::= ?
  peak-zone-pct/int ::= ?
  min-col/int ::= ?
  min-row/int ::= ?
  max-col/int ::= ?
  max-row/int ::= ?
  zone-pcts/ByteArray ::= ?
  seeded/bool ::= ?
  cols/int ::= ?
  rows/int ::= ?
  /**
  Estimated global brightness change versus the background in percent
    (`100` = unchanged, `200` = twice as bright, `50` = half as bright).
  The change is compensated for before zones are compared, so exposure drift
    and lights being switched on or off do not count as motion.
  */
  gain-pct/int ::= ?

  constructor
      .frame-index
      .mean-luma
      .active-zones
      .total-zones
      .peak-zone-pct
      .min-col
      .min-row
      .max-col
      .max-row
      .zone-pcts
      .seeded
      .cols
      .rows
      .gain-pct:

  /** Whether the whole scene got noticeably brighter or darker. */
  lighting-changed -> bool:
    return gain-pct < 85 or gain-pct > 118

  /** Human-readable active zone bounding box (`"none"` when inactive). */
  bbox-string -> string:
    if active-zones == 0: return "none"
    return "c=$min-col..$max-col,r=$min-row..$max-row"

/**
Zero-copy grid motion detector operating directly on leased 8-bit grayscale
DMA frame buffers using an exponential moving average (EMA) background model.
*/
class MotionGrid:
  width/int ::= ?
  height/int ::= ?
  cols/int ::= ?
  rows/int ::= ?
  pixel-threshold/int ::= ?
  zone-active-pct/int ::= ?

  background_/ByteArray ::= ?
  zone-counts_/List ::= ?
  zone-totals_/List ::= ?
  zone-curr-sums_/List ::= ?
  zone-bg-sums_/List ::= ?
  zone-gains_/List ::= ?
  seeded_/bool := false
  frame-index_/int := 0

  constructor
      --.width/int=160
      --.height/int=120
      --.cols/int=8
      --.rows/int=6
      --.pixel-threshold/int=22
      --.zone-active-pct/int=15:
    if width <= 0 or height <= 0 or cols <= 0 or rows <= 0:
      throw "INVALID_ARGUMENT"
    if cols > width or rows > height:
      throw "INVALID_ARGUMENT"
    if pixel-threshold <= 0 or not (1 <= zone-active-pct <= 100):
      throw "INVALID_ARGUMENT"
    background_ = ByteArray (width * height)
    zone-counts_ = List (cols * rows): 0
    zone-totals_ = List (cols * rows): 0
    zone-curr-sums_ = List (cols * rows): 0
    zone-bg-sums_ = List (cols * rows): 0
    zone-gains_ = List (cols * rows): 256
    height.repeat: | y |
      zr := (y * rows) / height
      row-base := zr * cols
      width.repeat: | x |
        zc := (x * cols) / width
        idx := row-base + zc
        zone-totals_[idx] = zone-totals_[idx] + 1

  /** Clears the EMA background model (call after reconfiguring back from JPEG). */
  reset -> none:
    seeded_ = false
    frame-index_ = 0

  /**
  Analyzes an 8-bit grayscale frame $gray (`width * height` bytes) in-place
  without copying the frame buffer.
  */
  analyze gray/ByteArray -> MotionReport:
    expected := width * height
    if gray.size < expected: throw "INVALID_ARGUMENT"

    total-zones := cols * rows
    zone-pcts := ByteArray total-zones
    frame-index_++

    if not seeded_:
      sum := 0
      expected.repeat: | i |
        v := gray[i]
        background_[i] = v
        sum += v
      seeded_ = true
      return MotionReport
          frame-index_
          (sum / expected)
          0
          total-zones
          0
          -1
          -1
          -1
          -1
          zone-pcts
          false
          cols
          rows
          100

    total-zones.repeat:
      zone-counts_[it] = 0
      zone-curr-sums_[it] = 0
      zone-bg-sums_[it] = 0

    // Pass 1: per-zone brightness of the frame and of the background.
    sum := 0
    height.repeat: | y |
      zr := (y * rows) / height
      z-row-base := zr * cols
      p-row-base := y * width
      width.repeat: | x |
        i := p-row-base + x
        zi := z-row-base + (x * cols) / width
        curr := gray[i]
        sum += curr
        zone-curr-sums_[zi] = zone-curr-sums_[zi] + curr
        zone-bg-sums_[zi] = zone-bg-sums_[zi] + background_[i]

    // Global lighting change (exposure drift, lights switched on/off) is
    // roughly multiplicative. Use the median of the per-zone brightness
    // ratios: an object covering fewer than half of the zones cannot move it.
    total-zones.repeat: | zi |
      bg-sum := zone-bg-sums_[zi]
      zone-gains_[zi] = bg-sum == 0
          ? 256
          : ((zone-curr-sums_[zi] * 256) + (bg-sum / 2)) / bg-sum
    sorted-gains := zone-gains_.copy
    sorted-gains.sort --in-place
    gain := sorted-gains[total-zones / 2]
    gain = max 32 (min 2048 gain)

    // Pass 2: compare against the lighting-compensated background.
    height.repeat: | y |
      zr := (y * rows) / height
      z-row-base := zr * cols
      p-row-base := y * width
      width.repeat: | x |
        i := p-row-base + x
        curr := gray[i]
        bg := background_[i]
        predicted := min 255 ((bg * gain + 128) >> 8)
        diff := curr >= predicted ? curr - predicted : predicted - curr
        if diff >= pixel-threshold:
          zc := (x * cols) / width
          zi := z-row-base + zc
          zone-counts_[zi] = zone-counts_[zi] + 1
        background_[i] = (bg * 7 + curr + 4) >> 3

    active := 0
    peak := 0
    min-col := cols
    min-row := rows
    max-col := -1
    max-row := -1

    rows.repeat: | r |
      base := r * cols
      cols.repeat: | c |
        zi := base + c
        moved := zone-counts_[zi]
        total := max 1 zone-totals_[zi]
        pct := (moved * 100) / total
        zone-pcts[zi] = pct
        if pct > peak: peak = pct
        if pct >= zone-active-pct:
          active++
          if c < min-col: min-col = c
          if c > max-col: max-col = c
          if r < min-row: min-row = r
          if r > max-row: max-row = r

    if active == 0:
      min-col = -1
      min-row = -1

    return MotionReport
        frame-index_
        (sum / expected)
        active
        total-zones
        peak
        min-col
        min-row
        max-col
        max-row
        zone-pcts
        true
        cols
        rows
        ((gain * 100) + 128) >> 8

  /** Renders a compact framed Unicode heatmap of motion percentages per zone. */
  render-heatmap report/MotionReport -> string:
    border := "+" + ("-" * (report.cols * 2)) + "+"
    lines := [border]
    report.rows.repeat: | r |
      row-str := "|"
      base := r * report.cols
      report.cols.repeat: | c |
        pct := report.zone-pcts[base + c]
        cell := "··"
        if pct >= zone-active-pct * 3:
          cell = "██"
        else if pct >= zone-active-pct * 2:
          cell = "▓▓"
        else if pct >= zone-active-pct:
          cell = "▒▒"
        else if pct >= 4:
          cell = "░░"
        row-str += cell
      row-str += "|"
      lines.add row-str
    lines.add border
    return lines.join "\n"

/** Authenticated, encrypted JPEG evidence bundle sealed by $EvidenceSealer. */
class SealedEvidence:
  event-id/int ::= ?
  nonce/ByteArray ::= ?
  aad/ByteArray ::= ?
  ciphertext/ByteArray ::= ?
  sha256-hex/string ::= ?
  plain-size/int ::= ?

  constructor .event-id .nonce .aad .ciphertext .sha256-hex .plain-size:

/**
Seals captured JPEG frames with hardware-accelerated PSA `SHA-256` and
`AES-128-GCM` authenticated encryption.

Uses a 4-byte random boot salt plus an 8-byte big-endian monotonic counter
(NIST SP 800-38D §8.2.1) so 12-byte GCM nonces remain unique within a boot
session even without Wi-Fi/BLE entropy sources active.
*/
class EvidenceSealer:
  key_/ByteArray ::= ?
  boot-salt_/ByteArray ::= ?
  seq_/int := 0

  constructor --key/ByteArray=(crypto.random --size=16):
    if key.size != 16: throw "INVALID_ARGUMENT"
    key_ = key.copy
    boot-salt_ = crypto.random --size=4

  /** Ephemeral key bytes (exposed for local round-trip verification). */
  key -> ByteArray:
    return key_.copy

  next-nonce_ -> ByteArray:
    seq_++
    nonce := ByteArray 12
    nonce.replace 0 boot-salt_
    io.BIG-ENDIAN.put-int64 nonce 4 seq_
    return nonce

  /** Computes `SHA-256`, encodes JSON metadata AAD, and seals $jpeg with `AES-128-GCM`. */
  seal jpeg/ByteArray
      --event-id/int
      --width/int
      --height/int
      --timestamp-us/int
      --active-zones/int
      --bbox/string -> SealedEvidence:
    digest := sha256.sha256 jpeg
    digest-hex := hex.encode digest
    metadata := {
      "eventId": event-id,
      "width": width,
      "height": height,
      "timestampUs": timestamp-us,
      "activeZones": active-zones,
      "bbox": bbox,
      "plainSize": jpeg.size,
      "sha256": digest-hex,
    }
    aad := json.encode metadata
    nonce := next-nonce_

    encryptor := aes.AesGcm.encryptor key_ nonce
    ciphertext := encryptor.encrypt jpeg --authenticated-data=aad
    return SealedEvidence event-id nonce aad ciphertext digest-hex jpeg.size

  /**
  Decrypts and authenticates $evidence using a fresh `AesGcm.decryptor`, then
  verifies the recovered plaintext `SHA-256` matches the authenticated AAD.
  */
  static open --key/ByteArray evidence/SealedEvidence -> ByteArray:
    if key.size != 16: throw "INVALID_ARGUMENT"
    decryptor := aes.AesGcm.decryptor key evidence.nonce
    plaintext := decryptor.decrypt evidence.ciphertext --authenticated-data=evidence.aad
    digest-hex := hex.encode (sha256.sha256 plaintext)
    meta := json.decode evidence.aad
    if digest-hex != evidence.sha256-hex or digest-hex != meta["sha256"]:
      throw "DIGEST_MISMATCH"
    return plaintext
