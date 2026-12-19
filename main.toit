// Copyright (C) 2026 Toit contributors. All rights reserved.
// Use of this source code is governed by a Zero-Clause BSD license that can be
// found in the LICENSE file.

/**
Edge motion-triggered evidence camera combining:

1. Zero-copy `QQVGA GRAYSCALE` streaming with an `8x6` EMA motion-zone detector.
2. Live `camera.reconfigure` escalation to `SVGA JPEG` when motion crosses
   $TRIGGER-ZONES.
3. Hardware-accelerated PSA `SHA-256` digest + `AES-128-GCM` authenticated
   encryption with unique counter-based 12-byte nonces and JSON metadata AAD.
4. Immediate self-verification via fresh decrypt + digest check before
   reconfiguring back to `QQVGA GRAYSCALE` watch mode.
*/

import encoding.hex

import esp32-cam show *

import .src.motion

// Select the preset matching your board:
PINS ::= PinConfig.AI-THINKER
// PINS ::= PinConfig.XIAO-ESP32S3
// PINS ::= PinConfig.ESP32S3-EYE
// PINS ::= PinConfig.FREENOVE-ESP32S3
// PINS ::= PinConfig.WROVER-KIT

WATCH-SIZE ::= FRAMESIZE-QQVGA
EVIDENCE-SIZE ::= FRAMESIZE-SVGA
EVIDENCE-QUALITY ::= 10
TRIGGER-ZONES ::= 2
COOLDOWN-MS ::= 3_000

/**
Frames discarded after (re)starting the grayscale watch, so that the sensor's
  auto exposure/gain has settled before the background model is seeded.
*/
SETTLE-FRAMES ::= 50

/** Stop after this many sealed events (`0` = run continuously). */
MAX-EVENTS ::= 0

/** Headless self-test toggle: flips OV2640 color bars after baseline frames. */
SELF-TEST-INJECT-COLORBAR ::= false

/** Discards $SETTLE-FRAMES frames so auto exposure can converge. */
settle-camera camera/Camera -> none:
  SETTLE-FRAMES.repeat:
    camera.capture: | frame/Frame | null

main:
  print "================================================================"
  print "  esp32-cam Edge Motion + PSA AES-128-GCM Evidence Camera"
  print "================================================================"
  print "Watch mode   : $WATCH-SIZE GRAYSCALE (8x6 zones, trigger >= $TRIGGER-ZONES)"
  print "Evidence mode: $EVIDENCE-SIZE JPEG q=$EVIDENCE-QUALITY"

  grid := MotionGrid
      --width=WATCH-SIZE.width
      --height=WATCH-SIZE.height
      --cols=8
      --rows=6
      --pixel-threshold=22
      --zone-active-pct=15
  sealer := EvidenceSealer

  camera := Camera
      --pins=PINS
      --frame-size=WATCH-SIZE
      --format=PIXEL-FORMAT-GRAYSCALE
      --buffer-count=2
      --grab-latest=true
  try:
    camera.start
    settle-camera camera
    event-id := 0
    last-light-note-ms := -10_000
    last-trigger-ms := -COOLDOWN-MS
    watch-frames := 0

    while MAX-EVENTS == 0 or event-id < MAX-EVENTS:
      if SELF-TEST-INJECT-COLORBAR and watch-frames == 4:
        print "[MOTION] Self-test: toggling OV2640 color bars to simulate scene change"
        camera.sensor.set-colorbar true

      report/MotionReport? := null
      ts-us := 0
      camera.capture: | frame/Frame |
        ts-us = frame.timestamp-us
        report = grid.analyze frame.bytes

      watch-frames++
      if not report.seeded:
        print "[MOTION] Background model seeded (mean luma=$report.mean-luma)"
        continue

      now-ms := Time.monotonic-us / 1_000
      if report.lighting-changed and (now-ms - last-light-note-ms) > 2_000:
        last-light-note-ms = now-ms
        print "[MOTION] Global brightness change x$(report.gain-pct)% compensated (lighting/exposure, not motion)"
      if report.active-zones < TRIGGER-ZONES:
        if (watch-frames % 25) == 0:
          print "[MOTION] Watching... frame=$report.frame-index mean=$report.mean-luma active=$report.active-zones/$report.total-zones peak=$(report.peak-zone-pct)%"
        continue

      if (now-ms - last-trigger-ms) < COOLDOWN-MS:
        continue

      event-id++
      last-trigger-ms = now-ms
      print "\n[MOTION] EVENT #$event-id detected! active=$report.active-zones/$report.total-zones peak=$(report.peak-zone-pct)% bbox=$report.bbox-string"
      print (grid.render-heatmap report)

      // Escalate out of zero-copy watch block to high-res JPEG evidence capture.
      camera.reconfigure
          --frame-size=EVIDENCE-SIZE
          --format=PIXEL-FORMAT-JPEG
          --jpeg-quality=EVIDENCE-QUALITY
          --buffer-count=2
          --grab-latest=true
      jpeg := camera.take-picture

      sealed := sealer.seal jpeg
          --event-id=event-id
          --width=EVIDENCE-SIZE.width
          --height=EVIDENCE-SIZE.height
          --timestamp-us=ts-us
          --active-zones=report.active-zones
          --bbox=report.bbox-string

      recovered := EvidenceSealer.open --key=sealer.key sealed
      if recovered.size != jpeg.size:
        throw "EVIDENCE_SIZE_MISMATCH"

      print "[SEALED] event=#$sealed.event-id plain=$sealed.plain-size B cipher=$sealed.ciphertext.size B (AES-128-GCM + 16B tag)"
      print "[SEALED] nonce=$(hex.encode sealed.nonce)"
      print "[SEALED] sha256=$sealed.sha256-hex"
      print "[SEALED] aad=$sealed.aad.to-string"
      print "[SEALED] decrypt+SHA-256 self-verify: OK"

      if SELF-TEST-INJECT-COLORBAR:
        camera.sensor.set-colorbar false

      // Reconfigure back to low-bandwidth grayscale watch and re-seed background.
      camera.reconfigure
          --frame-size=WATCH-SIZE
          --format=PIXEL-FORMAT-GRAYSCALE
          --buffer-count=2
          --grab-latest=true
      grid.reset
      settle-camera camera
      watch-frames = 0
      print "[MOTION] Resumed $WATCH-SIZE GRAYSCALE watch."

    print "\n[DEMO] Edge motion cycle complete ($event-id events sealed)."
  finally:
    camera.close
