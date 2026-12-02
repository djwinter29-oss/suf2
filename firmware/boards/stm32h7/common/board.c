// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include "board.h"

#include "suf2_board_config.h"

#define CONSOLE_BAUD 115200u

static volatile uint32_t ticks_ms;

/* Links without crt0: the CMSIS startup calls __libc_init_array, which calls _init. */
void _init(void) {}

void SysTick_Handler(void)
{
    ticks_ms++;
}

uint32_t board_millis(void)
{
    return ticks_ms;
}

static void gpio_mode(GPIO_TypeDef *port, unsigned pin, uint32_t mode)
{
    port->MODER = (port->MODER & ~(3u << (2 * pin))) | (mode << (2 * pin));
}

static void gpio_alternate(GPIO_TypeDef *port, unsigned pin, uint32_t af)
{
    volatile uint32_t *afr = &port->AFR[pin / 8];
    unsigned shift = 4 * (pin % 8);
    *afr = (*afr & ~(15u << shift)) | (af << shift);
    gpio_mode(port, pin, 2u);
}

static const struct {
    GPIO_TypeDef *port;
    unsigned pin;
} leds[BOARD_LED_COUNT] = {
    [BOARD_LED_GREEN] = {GPIOB, 0},
    [BOARD_LED_YELLOW] = {GPIOE, 1},
    [BOARD_LED_RED] = {GPIOB, 14},
};

#define BUTTON_PORT GPIOC
#define BUTTON_PIN 13u
#define GPIO_CLOCKS (RCC_AHB4ENR_GPIOBEN | RCC_AHB4ENR_GPIOCEN | RCC_AHB4ENR_GPIODEN | RCC_AHB4ENR_GPIOEEN)

void board_init(void)
{
    RCC->AHB4ENR |= GPIO_CLOCKS;
    (void)RCC->AHB4ENR;
    for (unsigned i = 0; i < BOARD_LED_COUNT; i++) {
        leds[i].port->BSRR = 1u << (leds[i].pin + 16);
        gpio_mode(leds[i].port, leds[i].pin, 1u);
    }
    /* B1 has an external pull-down and reads high while pressed. */
    gpio_mode(BUTTON_PORT, BUTTON_PIN, 0u);

    SysTick->LOAD = SystemCoreClock / 1000u - 1u;
    SysTick->VAL = 0;
    SysTick->CTRL = SysTick_CTRL_CLKSOURCE_Msk | SysTick_CTRL_TICKINT_Msk | SysTick_CTRL_ENABLE_Msk;
    /* The loader hands over with interrupts masked. */
    __enable_irq();
}

void board_usb_init(void)
{
    RCC->CR |= RCC_CR_HSI48ON;
    while (!(RCC->CR & RCC_CR_HSI48RDY)) {}
    RCC->D2CCIP2R |= RCC_D2CCIP2R_USBSEL;
    RCC->APB1HENR |= RCC_APB1HENR_CRSEN;
    (void)RCC->APB1HENR;
    CRS->CFGR = (CRS->CFGR & ~CRS_CFGR_SYNCSRC) | CRS_CFGR_SYNCSRC_1;
    CRS->CR |= CRS_CR_AUTOTRIMEN | CRS_CR_CEN;

    PWR->CR3 |= PWR_CR3_USB33DEN;
    while (!(PWR->CR3 & PWR_CR3_USB33RDY)) {}

    RCC->AHB4ENR |= RCC_AHB4ENR_GPIOAEN;
    (void)RCC->AHB4ENR;
    for (unsigned pin = 11; pin <= 12; pin++) {
        GPIOA->OSPEEDR |= 3u << (2 * pin);
        GPIOA->AFR[1] = (GPIOA->AFR[1] & ~(15u << (4 * (pin - 8)))) | (10u << (4 * (pin - 8)));
        GPIOA->MODER = (GPIOA->MODER & ~(3u << (2 * pin))) | (2u << (2 * pin));
    }
    GPIOA->MODER &= ~(3u << (2 * 9));

    RCC->AHB1ENR |= RCC_AHB1ENR_USB2OTGFSEN;
    (void)RCC->AHB1ENR;
    USB_OTG_FS->GCCFG |= USB_OTG_GCCFG_VBDEN;
}

void board_deinit(void)
{
    SysTick->CTRL = 0;
    SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
    RCC->AHB4RSTR |= GPIO_CLOCKS;
    RCC->AHB4RSTR &= ~GPIO_CLOCKS;
    RCC->AHB4ENR &= ~GPIO_CLOCKS;
    RCC->APB1LRSTR |= RCC_APB1LRSTR_USART3RST;
    RCC->APB1LRSTR &= ~RCC_APB1LRSTR_USART3RST;
    RCC->APB1LENR &= ~RCC_APB1LENR_USART3EN;
}

void board_led(board_led_t led, bool on)
{
    if ((unsigned)led >= BOARD_LED_COUNT) return;
    leds[led].port->BSRR = 1u << (leds[led].pin + (on ? 0 : 16));
}

bool board_button_pressed(void)
{
    return (BUTTON_PORT->IDR >> BUTTON_PIN) & 1u;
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
    RCC->AHB4ENR |= RCC_AHB4ENR_GPIODEN;
    RCC->APB1LENR |= RCC_APB1LENR_USART3EN;
    (void)RCC->APB1LENR;
    gpio_alternate(GPIOD, 8, 7u);
    gpio_alternate(GPIOD, 9, 7u);
    /* USART3 runs from PCLK1, which equals the HSI core clock after reset. */
    USART3->CR1 = 0;
    USART3->BRR = (SystemCoreClock + CONSOLE_BAUD / 2u) / CONSOLE_BAUD;
    USART3->CR1 = USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
}

void board_console_write(const char *text)
{
    for (; *text; text++) {
        if (*text == '\n') {
            while (!(USART3->ISR & USART_ISR_TXE_TXFNF)) {}
            USART3->TDR = '\r';
        }
        while (!(USART3->ISR & USART_ISR_TXE_TXFNF)) {}
        USART3->TDR = (uint8_t)*text;
    }
    while (!(USART3->ISR & USART_ISR_TC)) {}
}

int board_console_getc(void)
{
    if (USART3->ISR & USART_ISR_ORE) USART3->ICR = USART_ICR_ORECF;
    if (!(USART3->ISR & USART_ISR_RXNE_RXFNE)) return -1;
    return (int)(USART3->RDR & 0xffu);
}

static void backup_access(bool enable)
{
    if (enable) {
        RCC->APB4ENR |= RCC_APB4ENR_RTCAPBEN;
        (void)RCC->APB4ENR;
        PWR->CR1 |= PWR_CR1_DBP;
        while (!(PWR->CR1 & PWR_CR1_DBP)) {}
    } else {
        PWR->CR1 &= ~PWR_CR1_DBP;
        RCC->APB4ENR &= ~RCC_APB4ENR_RTCAPBEN;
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
    bool requested = RTC->BKP0R == SUF2_UPDATE_REQUEST_MAGIC && RTC->BKP1R == ~SUF2_UPDATE_REQUEST_MAGIC;
    RTC->BKP0R = 0;
    RTC->BKP1R = 0;
    backup_access(false);
    return requested;
}

void board_reset(void)
{
    NVIC_SystemReset();
}
