#pragma once
// 11jf: the two names the KEY sets on its way into the Arduino core (fido_hid.h,
// __wrap_tinyusb_init). On the KEY the linker supplies __real_tinyusb_init.
typedef int esp_err_t;
typedef struct { const char* product_name; const char* manufacturer_name; } tinyusb_device_config_t;
extern "C" inline __attribute__((weak, used)) esp_err_t __real_tinyusb_init(tinyusb_device_config_t*) { return 0; }
