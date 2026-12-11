#include "furi_hal_flash_mode.h"

#include <furi.h>
#include <furi_hal_usb_cdc.h>

#include <esp_system.h>
#include <soc/soc.h>
#include <soc/rtc_cntl_reg.h>

#include <string.h>

#define TAG "FlashMode"

#define FLASH_MODE_CDC_ITF 0
#define FLASH_MODE_LINE_MAX 24

/* The ROM download mode is normally entered by holding G0 while the USB cable
 * is plugged in. Repeated plugging wears out the connector, and the ESP32-S3
 * cannot be reset into the bootloader from the host because TinyUSB owns the
 * USB peripheral while this firmware runs.
 *
 * Instead the host sends the magic line "!flash" over the CDC interface. We
 * set the ROM's force-download flag and reset, so the chip comes back up in
 * the ROM bootloader with the cable untouched. After writing the image,
 * `esptool --after watchdog_reset` starts the firmware again.
 */
static int32_t flash_mode_worker(void* context) {
    UNUSED(context);

    char line[FLASH_MODE_LINE_MAX];
    size_t len = 0;

    while(true) {
        uint8_t c = 0;
        int32_t received = furi_hal_cdc_receive(FLASH_MODE_CDC_ITF, &c, 1);

        if(received == 1) {
            if(c == '\r' || c == '\n') {
                line[len] = '\0';
                len = 0;
                if(strcmp(line, "!flash") == 0) {
                    FURI_LOG_W(TAG, "Rebooting into ROM download mode");
                    /* Give the log line time to reach the host before the
                     * USB peripheral goes away with the reset. */
                    furi_delay_ms(50);
                    REG_WRITE(RTC_CNTL_OPTION1_REG, RTC_CNTL_FORCE_DOWNLOAD_BOOT);
                    esp_restart();
                }
            } else if(len < sizeof(line) - 1) {
                line[len++] = (char)c;
            } else {
                /* Overlong line: drop it and resynchronise on the next one. */
                len = 0;
            }
        } else {
            furi_delay_ms(20);
        }
    }

    return 0;
}

void furi_hal_flash_mode_start(void) {
    FuriThread* thread = furi_thread_alloc_ex("FlashMode", 2048, flash_mode_worker, NULL);
    furi_thread_set_priority(thread, FuriThreadPriorityNormal);
    furi_thread_start(thread);
}
