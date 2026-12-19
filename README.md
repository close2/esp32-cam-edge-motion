# esp32-cam-edge-motion

An edge motion-triggered evidence camera demonstrating zero-copy computer vision,
dynamic resolution/format switching, and hardware-accelerated PSA Crypto
(`SHA-256` + `AES-128-GCM`):

1. Streams `QQVGA GRAYSCALE` zero-copy frames directly into an `8x6` EMA
   background motion detector (`MotionGrid`).
   The model compensates for **global lighting changes**: each frame it
   estimates the scene-wide brightness gain as the median of the per-zone
   brightness ratios and scales the background by it before comparing. Exposure
   drift and lights being switched on or off are therefore not motion
   (an object covering fewer than half of the zones cannot move the median), and
   a brightness-only change is logged as `Global brightness change ... compensated`.
   After every mode switch `SETTLE-FRAMES` frames are discarded so the sensor's
   auto exposure converges before the background is seeded.
2. When at least `TRIGGER-ZONES` zones exceed threshold, prints a framed
   Unicode motion heatmap and bounding box.
3. Reconfigures the camera to `SVGA JPEG`, captures evidence, seals it with a
   `SHA-256` digest, JSON metadata AAD, unique 12-byte counter-based nonce
   (4-byte random boot salt + 8-byte monotonic counter), and `AES-128-GCM`.
4. Self-verifies decryption + digest match via a fresh `AesGcm.decryptor`, then
   reconfigures back to `QQVGA GRAYSCALE` and re-seeds the background model.

## Run

Edit `PINS` and optional trigger thresholds at the top of [`main.toit`](main.toit),
then run on ESP32 (with `esp32-spiram` / PSRAM) or ESP32-S3:

```bash
jag run main.toit
```

## Host Unit Tests

```bash
toit run --project-root . tests/motion-test.toit
```

## Firmware

This demo needs a Toit firmware with `esp32.dvp` (ESP-IDF 6.1.1, `CONFIG_TOIT_ENABLE_DVP=y`; for the AI-Thinker ESP32-CAM use an `esp32-spiram` envelope). Most of that is not yet in an official Toit release. Which pull requests are required, how to build the firmware, and what to migrate once they are merged is tracked in [close2/toit-pending-changes](https://github.com/close2/toit-pending-changes).

## Dependencies

`esp32-cam` is pinned by `package.lock` to [close2/toit-cam](https://github.com/close2/toit-cam) `v0.1.1` (declared by URL in `package.yaml`; the package is not in the registry, so `toit pkg install` with a package name will not find it).
