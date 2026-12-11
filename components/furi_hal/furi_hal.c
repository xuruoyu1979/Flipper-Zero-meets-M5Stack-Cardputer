#include "furi_hal.h"
#include "boards/board.h"
#include <furi_hal_gpio.h>
#include "furi_hal_flash_mode.h"
#include <esp_log.h>
#include <nvs_flash.h>

static const char* TAG = "FuriHal";

void furi_hal_init_early(void) {
    furi_hal_cortex_init_early();

#ifdef BOARD_PIN_PWR_EN
    /* Power-enable must be set early — powers CC1101, BQ27220 fuel gauge, WS2812 */
    static const GpioPin pwr_en = {.port = NULL, .pin = BOARD_PIN_PWR_EN};
    furi_hal_gpio_init_simple(&pwr_en, GpioModeOutputPushPull);
    furi_hal_gpio_write(&pwr_en, true);
    ESP_LOGI(TAG, "PWR_EN GPIO%d set HIGH", BOARD_PIN_PWR_EN);
#endif

#ifdef BOARD_PIN_NRF24_CSN
    furi_hal_gpio_init_simple(&gpio_nrf24_cs, GpioModeOutputPushPull);
    furi_hal_gpio_write(&gpio_nrf24_cs, true);
    ESP_LOGI(TAG, "NRF24_CSN GPIO%d set HIGH (deselect)", gpio_nrf24_cs.pin);
#endif

#ifdef BOARD_PIN_NRF24_CE
#if defined(BOARD_NRF24_CE_SHARED_WITH_NFC) && BOARD_NRF24_CE_SHARED_WITH_NFC
    /* G4 doubles as the ST25R3916 IRQ (M5Stack Cap CC1101 / U219) and as the
     * SX1262 DIO1 (M5Stack Cap LoRa). Both are outputs from the cap, so do not
     * drive the line low here — park it as a pulled-down input. An nRF24
     * module plugged into the same header still sees CE low (standby). */
    furi_hal_gpio_init(&gpio_nrf24_ce, GpioModeInput, GpioPullDown, GpioSpeedLow);
    ESP_LOGI(TAG, "NRF24_CE GPIO%d parked as input (shared with Cap NFC/LoRa)", gpio_nrf24_ce.pin);
#else
    furi_hal_gpio_init_simple(&gpio_nrf24_ce, GpioModeOutputPushPull);
    furi_hal_gpio_write(&gpio_nrf24_ce, false);
    ESP_LOGI(TAG, "NRF24_CE GPIO%d set LOW (standby)", gpio_nrf24_ce.pin);
#endif
#endif

    ESP_LOGI(TAG, "Early init complete");
}

void furi_hal_deinit_early(void) {
}

void furi_hal_init(void) {
    /* NVS is required by WiFi and BLE — init once at boot */
    esp_err_t nvs_err = nvs_flash_init();
    if(nvs_err == ESP_ERR_NVS_NO_FREE_PAGES || nvs_err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }

    furi_hal_module_pins_load();
    furi_hal_m5unit_init();

    furi_hal_rtc_init();
    furi_hal_version_init();
    furi_hal_power_init();
    furi_hal_crypto_init();
    furi_hal_subghz_init();
    furi_hal_usb_init();
    furi_hal_light_init();
    furi_hal_display_init();
    furi_hal_speaker_init();
    furi_hal_nfc_init();
    furi_hal_flash_mode_start();
    ESP_LOGI(TAG, "Init complete");
}
