// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include <stdio.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "update_request.h"

#if CONFIG_SUF2_BLINK_LED_WS2812
#include "led_strip.h"
#endif

#define TAG "blink"
#define BLINK_INTERVAL_MS 500
#define BOOT_HOLD_MS 1000

static void request_recovery(void)
{
    ESP_LOGI(TAG, "Requesting SUF2 recovery");
    suf2_esp32_set_update_request();
    esp_restart();
}

#if CONFIG_SUF2_BLINK_LED_WS2812
static led_strip_handle_t configure_led(void)
{
    const led_strip_config_t strip_config = {
        .strip_gpio_num = CONFIG_SUF2_BLINK_GPIO,
        .max_leds = 1,
        .led_pixel_format = LED_PIXEL_FORMAT_GRB,
        .led_model = LED_MODEL_WS2812,
    };
    const led_strip_rmt_config_t rmt_config = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10 * 1000 * 1000,
    };
    led_strip_handle_t strip;
    ESP_ERROR_CHECK(led_strip_new_rmt_device(&strip_config, &rmt_config, &strip));
    ESP_ERROR_CHECK(led_strip_clear(strip));
    return strip;
}

static void set_led(led_strip_handle_t strip, bool on)
{
    if (on) {
        ESP_ERROR_CHECK(led_strip_set_pixel(strip, 0, 48, 48, 48));
        ESP_ERROR_CHECK(led_strip_refresh(strip));
    } else {
        ESP_ERROR_CHECK(led_strip_clear(strip));
    }
}
#else
static void set_led(bool on)
{
    ESP_ERROR_CHECK(gpio_set_level(CONFIG_SUF2_BLINK_GPIO, on));
}
#endif

void app_main(void)
{
    const gpio_config_t button_config = {
        .pin_bit_mask = 1ULL << GPIO_NUM_0,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&button_config));
#if CONFIG_SUF2_BLINK_LED_WS2812
    led_strip_handle_t strip = configure_led();
    ESP_LOGI(TAG, "White/off WS2812 blink on GPIO %d", CONFIG_SUF2_BLINK_GPIO);
#else
    const gpio_config_t led_config = {
        .pin_bit_mask = 1ULL << CONFIG_SUF2_BLINK_GPIO,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_ERROR_CHECK(gpio_config(&led_config));
    ESP_LOGI(TAG, "External LED blink on GPIO %d", CONFIG_SUF2_BLINK_GPIO);
#endif
    ESP_LOGI(TAG, "Type u or hold BOOT for 1s while running to enter SUF2 recovery");

    TickType_t previous_blink = xTaskGetTickCount();
    TickType_t boot_pressed_at = 0;
    bool boot_hold_active = false;
    bool on = false;
    for (;;) {
        TickType_t now = xTaskGetTickCount();
        if (getchar() == 'u') {
            request_recovery();
        }
        if (gpio_get_level(GPIO_NUM_0) == 0) {
            if (!boot_hold_active) {
                boot_pressed_at = now;
                boot_hold_active = true;
            } else if (now - boot_pressed_at >= pdMS_TO_TICKS(BOOT_HOLD_MS)) {
                ESP_LOGI(TAG, "BOOT held; release to enter SUF2 recovery");
                while (gpio_get_level(GPIO_NUM_0) == 0) {
                    vTaskDelay(pdMS_TO_TICKS(20));
                }
                request_recovery();
            }
        } else {
            boot_hold_active = false;
        }
        if (now - previous_blink >= pdMS_TO_TICKS(BLINK_INTERVAL_MS)) {
            on = !on;
#if CONFIG_SUF2_BLINK_LED_WS2812
            set_led(strip, on);
#else
            set_led(on);
#endif
            previous_blink = now;
        }
        clearerr(stdin);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}
