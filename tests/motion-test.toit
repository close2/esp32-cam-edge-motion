// Copyright (C) 2026 Toit contributors. All rights reserved.
// Use of this source code is governed by a Zero-Clause BSD license that can be
// found in the LICENSE file.

import expect show *

import ..src.motion

main:
  test-motion-grid-detection-and-adaptation
  test-lighting-changes-are-not-motion
  test-evidence-sealer-roundtrip-and-tamper
  print "motion-test: PASS"

test-motion-grid-detection-and-adaptation -> none:
  width := 32
  height := 24
  grid := MotionGrid
      --width=width
      --height=height
      --cols=8
      --rows=6
      --pixel-threshold=20
      --zone-active-pct=15

  static-frame := ByteArray (width * height): 60
  r0 := grid.analyze static-frame
  expect-not r0.seeded
  expect-equals 0 r0.active-zones
  expect-equals "none" r0.bbox-string

  r1 := grid.analyze static-frame
  expect r1.seeded
  expect-equals 0 r1.active-zones
  expect-equals 0 r1.peak-zone-pct

  // Paint a bright 8x8 object spanning columns 4..5, rows 2..3.
  moved := static-frame.copy
  for y := 8; y < 16; y++:
    for x := 16; x < 24; x++:
      moved[y * width + x] = 200

  r2 := grid.analyze moved
  expect r2.seeded
  expect-equals 4 r2.active-zones
  expect-equals 100 r2.peak-zone-pct
  expect-equals 4 r2.min-col
  expect-equals 5 r2.max-col
  expect-equals 2 r2.min-row
  expect-equals 3 r2.max-row
  expect-equals "c=4..5,r=2..3" r2.bbox-string

  heatmap := grid.render-heatmap r2
  expect (heatmap.contains "█")
  expect-equals 8 (heatmap.split "\n").size

  // EMA background adapts once the bright object remains stationary.
  40.repeat: grid.analyze moved
  r-adapted := grid.analyze moved
  expect-equals 0 r-adapted.active-zones

  // After reset, the next frame re-seeds cleanly.
  grid.reset
  r-reseed := grid.analyze static-frame
  expect-not r-reseed.seeded
  expect-equals 0 r-reseed.active-zones

/** Textured background so that zones differ and per-pixel values vary. */
textured-frame width/int height/int scale-pct/int -> ByteArray:
  return ByteArray (width * height): | i |
    base := 40 + ((i % width) * 90 / width) + ((i / width) % 7) * 6
    min 255 ((base * scale-pct) / 100)

test-lighting-changes-are-not-motion -> none:
  width := 32
  height := 24
  new-grid := : MotionGrid --width=width --height=height --cols=8 --rows=6 --pixel-threshold=20 --zone-active-pct=15

  // Lights switched on (x1.6), exposure drift (x1.10), lights switched off (x0.4).
  [160, 110, 40].do: | scale |
    grid := new-grid.call
    base := textured-frame width height 100
    grid.analyze base
    expect-equals 0 (grid.analyze base).active-zones
    changed := grid.analyze (textured-frame width height scale)
    expect changed.seeded
    expect-equals 0 changed.active-zones
    expect (changed.gain-pct - scale).abs <= 6
    if scale == 160 or scale == 40: expect changed.lighting-changed
    if scale == 110: expect-not changed.lighting-changed

  // The same lighting change plus a real object is still detected.
  grid := new-grid.call
  grid.analyze (textured-frame width height 100)
  grid.analyze (textured-frame width height 100)
  bright := textured-frame width height 160
  for y := 8; y < 16; y++:
    for x := 16; x < 24; x++:
      bright[y * width + x] = 20
  report := grid.analyze bright
  expect report.active-zones >= 2
  expect report.lighting-changed
  expect report.min-col >= 4
  expect report.max-col <= 5
  expect report.min-row >= 2
  expect report.max-row <= 3

test-evidence-sealer-roundtrip-and-tamper -> none:
  key := ByteArray 16: (it * 13 + 7) & 0xff
  sealer := EvidenceSealer --key=key
  sample-jpeg := #[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x01, 0x02, 0xff, 0xd9]

  e1 := sealer.seal sample-jpeg
      --event-id=1
      --width=800
      --height=600
      --timestamp-us=99_000
      --active-zones=4
      --bbox="c=4..5,r=2..3"
  e2 := sealer.seal sample-jpeg
      --event-id=2
      --width=800
      --height=600
      --timestamp-us=105_000
      --active-zones=3
      --bbox="c=1..2,r=0..1"

  // Monotonic counter guarantees unique 12-byte GCM nonces.
  expect-equals 12 e1.nonce.size
  expect-not-equals e1.nonce e2.nonce
  expect-equals (sample-jpeg.size + 16) e1.ciphertext.size
  expect-equals 64 e1.sha256-hex.size

  recovered := EvidenceSealer.open --key=key e1
  expect-equals sample-jpeg recovered

  // Reject modified ciphertext.
  bad-ct := e1.ciphertext.copy
  bad-ct[0] ^= 0x01
  tampered-ct := SealedEvidence e1.event-id e1.nonce e1.aad bad-ct e1.sha256-hex e1.plain-size
  expect-throw "INVALID_SIGNATURE":
    EvidenceSealer.open --key=key tampered-ct

  // Reject modified AAD metadata.
  bad-aad := e1.aad.copy
  bad-aad[bad-aad.size - 2] ^= 0x01
  tampered-aad := SealedEvidence e1.event-id e1.nonce bad-aad e1.ciphertext e1.sha256-hex e1.plain-size
  expect-throw "INVALID_SIGNATURE":
    EvidenceSealer.open --key=key tampered-aad
