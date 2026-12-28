#pragma once
#define PROGMEM
#define pgm_read_ptr(p) (*(void* const*)(p))
#define strcpy_P strcpy
#define strcmp_P strcmp
