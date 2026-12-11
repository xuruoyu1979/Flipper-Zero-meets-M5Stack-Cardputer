#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Start the USB flash-mode watcher.
 *
 * The ESP32-S3 only exposes the ROM download mode when the chip resets with
 * the boot strapping pin held low (G0) - the application owns the USB
 * peripheral, so esptool cannot reset it over the cable. Since flashing the
 * firmware every iteration would mean unplugging and replugging the board,
 * this watcher accepts the magic line "!flash" on the CDC interface and
 * resets into the ROM bootloader instead.
 *
 * Combined with `esptool --after watchdog_reset` (which boots the firmware
 * again without touching the cable) the whole flash cycle becomes cable-free.
 */
void furi_hal_flash_mode_start(void);

#ifdef __cplusplus
}
#endif
