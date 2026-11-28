/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_COMPAT_H
#define R1_COMPAT_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/build_bug.h>

#define R1_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#define r1_memset  memset
#define r1_memcpy  memcpy
#define r1_memcmp  memcmp
#define r1_strlen  strlen
#define r1_strncmp strncmp
#define r1_strnlen strnlen
#else
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   s8;
typedef int16_t  s16;
typedef int32_t  s32;
typedef int64_t  s64;

#define R1_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#define r1_memset  memset
#define r1_memcpy  memcpy
#define r1_memcmp  memcmp
#define r1_strlen  strlen
#define r1_strncmp strncmp
#define r1_strnlen strnlen
#endif

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif

#endif /* R1_COMPAT_H */
