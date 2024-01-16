#pragma once

#include <stdlib.h>

unsigned char *hex_encode(const unsigned char *bin, size_t len);
size_t hex_decode(const char *hex, unsigned char **out);