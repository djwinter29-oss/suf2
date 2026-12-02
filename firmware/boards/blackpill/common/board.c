// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include "board.h"

#include "suf2_board_config.h"

#define CONSOLE_BAUD 115200u
#define CLOCK_TIMEOUT 1000000u
#define LED_PIN 13u
#define BUTTON_PIN 0u

static volatile uint32_t ticks_ms;
static uint32_t led_states;

void _init(void) {}

void SysTick_Handler(void)
{
    ticks_ms++;
}

uint32_t board_millis(void)
{
    return ticks_ms;
}

static bool wait_for(volatile uint32_t *reg, uint32_t mask, uint32_t expected)
{
    for (uint32_t i = 0; i < CLOCK_TIMEOUT; i++) {
        if ((*reg & mask) == expected) return true;
    }
    return false;
}

static bool clock_init(void)
{
    RCC->APB1ENR |= RCC_APB1ENR_PWREN;
    (void)RCC->APB1ENR;
    PWR->CR = (PWR->CR & ~PWR_CR_VOS) | PWR_CR_VOS_1;
    if (!wait_for(&PWR->CSR, PWR_CSR_VOSRDY, PWR_CSR_VOSRDY)) return false;

    RCC->CR |= RCC_CR_HSEON;
    if (!wait_for(&RCC->CR, RCC_CR_HSERDY, RCC_CR_HSERDY)) return false;

    FLASH->ACR = FLASH_ACR_PRFTEN | FLASH_ACR_ICEN | FLASH_ACR_DCEN | FLASH_ACR_LATENCY_2WS;
    RCC->CFGR = (RCC->CFGR & ~(RCC_CFGR_HPRE | RCC_CFGR_PPRE1 | RCC_CFGR_PPRE2 | RCC_CFGR_SW)) |
                RCC_CFGR_PPRE1_DIV2 | RCC_CFGR_SW_HSI;
    RCC->PLLCFGR = 25u | (336u << RCC_PLLCFGR_PLLN_Pos) | RCC_PLLCFGR_PLLSRC_HSE |
                   RCC_PLLCFGR_PLLP_0 | (7u << RCC_PLLCFGR_PLLQ_Pos);
    RCC->CR |= RCC_CR_PLLON;
    if (!wait_for(&RCC->CR, RCC_CR_PLLRDY, RCC_CR_PLLRDY)) return false;

    RCC->CFGR = (RCC->CFGR & ~RCC_CFGR_SW) | RCC_CFGR_SW_PLL;
    if (!wait_for(&RCC->CFGR, RCC_CFGR_SWS, RCC_CFGR_SWS_PLL)) return false;
    SystemCoreClockUpdate();
    return SystemCoreClock == 84000000u;
}

void board_init(void)
{
    RCC->AHB1ENR |= RCC_AHB1ENR_GPIOAEN | RCC_AHB1ENR_GPIOCEN;
    (void)RCC->AHB1ENR;

    GPIOC->BSRR = 1u << LED_PIN;
    led_states = 0;
    GPIOC->MODER = (GPIOC->MODER & ~(3u << (LED_PIN * 2u))) | (1u << (LED_PIN * 2u));
    GPIOA->MODER &= ~(3u << (BUTTON_PIN * 2u));
    GPIOA->PUPDR = (GPIOA->PUPDR & ~(3u << (BUTTON_PIN * 2u))) | (1u << (BUTTON_PIN * 2u));

    if (!clock_init()) {
        board_led(BOARD_LED_RED, true);
        for (;;) __WFI();
    }

    SysTick->LOAD = SystemCoreClock / 1000u - 1u;
    SysTick->VAL = 0;
    SysTick->CTRL = SysTick_CTRL_CLKSOURCE_Msk | SysTick_CTRL_TICKINT_Msk | SysTick_CTRL_ENABLE_Msk;
    __enable_irq();
}

void board_usb_init(void)
{
    RCC->AHB1ENR |= RCC_AHB1ENR_GPIOAEN;
    RCC->AHB2ENR |= RCC_AHB2ENR_OTGFSEN;
    (void)RCC->AHB2ENR;

    for (unsigned pin = 11u; pin <= 12u; pin++) {
        unsigned shift = 2u * pin;
        GPIOA->OSPEEDR = (GPIOA->OSPEEDR & ~(3u << shift)) | (3u << shift);
        GPIOA->PUPDR &= ~(3u << shift);
        GPIOA->AFR[1] = (GPIOA->AFR[1] & ~(15u << (4u * (pin - 8u)))) |
                        (10u << (4u * (pin - 8u)));
        GPIOA->MODER = (GPIOA->MODER & ~(3u << shift)) | (2u << shift);
    }
    /* Black Pill V2 does not route USB VBUS to PA9. */
    USB_OTG_FS->GCCFG = (USB_OTG_FS->GCCFG & ~(USB_OTG_GCCFG_VBUSASEN | USB_OTG_GCCFG_VBUSBSEN)) |
                        USB_OTG_GCCFG_PWRDWN | USB_OTG_GCCFG_NOVBUSSENS;
}

void board_deinit(void)
{
    SysTick->CTRL = 0;
    SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;

    RCC->AHB2RSTR |= RCC_AHB2RSTR_OTGFSRST;
    RCC->AHB2RSTR &= ~RCC_AHB2RSTR_OTGFSRST;
    RCC->AHB2ENR &= ~RCC_AHB2ENR_OTGFSEN;
    RCC->APB1RSTR |= RCC_APB1RSTR_USART2RST;
    RCC->APB1RSTR &= ~RCC_APB1RSTR_USART2RST;
    RCC->APB1ENR &= ~RCC_APB1ENR_USART2EN;
    RCC->AHB1RSTR |= RCC_AHB1RSTR_GPIOARST | RCC_AHB1RSTR_GPIOCRST;
    RCC->AHB1RSTR &= ~(RCC_AHB1RSTR_GPIOARST | RCC_AHB1RSTR_GPIOCRST);
    RCC->AHB1ENR &= ~(RCC_AHB1ENR_GPIOAEN | RCC_AHB1ENR_GPIOCEN);
}

void board_led(board_led_t led, bool on)
{
    if ((unsigned)led >= BOARD_LED_COUNT) return;
    if (on) led_states |= 1u << (unsigned)led;
    else led_states &= ~(1u << (unsigned)led);
    GPIOC->BSRR = 1u << (LED_PIN + (led_states ? 16u : 0u));
}

bool board_button_pressed(void)
{
    return (GPIOA->IDR & (1u << BUTTON_PIN)) == 0u;
}

bool board_button_held(uint32_t ms)
{
    uint32_t start = board_millis();
    do {
        if (!board_button_pressed()) return false;
    } while (board_millis() - start < ms);
    return true;
}

void board_console_init(void)
{
    RCC->AHB1ENR |= RCC_AHB1ENR_GPIOAEN;
    RCC->APB1ENR |= RCC_APB1ENR_USART2EN;
    (void)RCC->APB1ENR;
    for (unsigned pin = 2u; pin <= 3u; pin++) {
        unsigned shift = 2u * pin;
        GPIOA->AFR[0] = (GPIOA->AFR[0] & ~(15u << (4u * pin))) | (7u << (4u * pin));
        GPIOA->MODER = (GPIOA->MODER & ~(3u << shift)) | (2u << shift);
    }
    USART2->CR1 = 0;
    USART2->BRR = (SystemCoreClock / 2u + CONSOLE_BAUD / 2u) / CONSOLE_BAUD;
    USART2->CR1 = USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
}

void board_console_write(const char *text)
{
    for (; *text; text++) {
        if (*text == '\n') {
            while (!(USART2->SR & USART_SR_TXE)) {}
            USART2->DR = '\r';
        }
        while (!(USART2->SR & USART_SR_TXE)) {}
        USART2->DR = (uint8_t)*text;
    }
    while (!(USART2->SR & USART_SR_TC)) {}
}

int board_console_getc(void)
{
    if (USART2->SR & USART_SR_ORE) (void)USART2->DR;
    if (!(USART2->SR & USART_SR_RXNE)) return -1;
    return (int)(USART2->DR & 0xffu);
}

static void backup_access(bool enable)
{
    RCC->APB1ENR |= RCC_APB1ENR_PWREN;
    (void)RCC->APB1ENR;
    if (enable) {
        PWR->CR |= PWR_CR_DBP;
        while (!(PWR->CR & PWR_CR_DBP)) {}
    } else {
        PWR->CR &= ~PWR_CR_DBP;
    }
}

void board_request_update(void)
{
    backup_access(true);
    RTC->BKP0R = SUF2_UPDATE_REQUEST_MAGIC;
    RTC->BKP1R = ~SUF2_UPDATE_REQUEST_MAGIC;
    backup_access(false);
}

bool board_take_update_request(void)
{
    backup_access(true);
    bool requested = RTC->BKP0R == SUF2_UPDATE_REQUEST_MAGIC &&
                     RTC->BKP1R == ~SUF2_UPDATE_REQUEST_MAGIC;
    RTC->BKP0R = 0;
    RTC->BKP1R = 0;
    backup_access(false);
    return requested;
}

void board_reset(void)
{
    NVIC_SystemReset();
}
