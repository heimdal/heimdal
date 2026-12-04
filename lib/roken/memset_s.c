/***********************************************************************
 * Copyright (c) 2015, Your File System Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * - Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 *
 * - Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in
 *   the documentation and/or other materials provided with the
 *   distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 **********************************************************************/

#include <config.h>
#include "roken.h"

int ROKEN_LIB_FUNCTION
memset_s(void *s, size_t smax, int c, size_t n)
{
#if defined(HAVE_MEMSET_EXPLICIT) && HAVE_DECL_MEMSET_EXPLICIT
    memset_explicit(s, c, n);
#elif defined(HAVE_EXPLICIT_BZERO) && HAVE_DECL_EXPLICIT_BZERO
    if (c == 0) {
	explicit_bzero(s, n);
    } else {
	memset(s, c, n);
	__asm__ __volatile__("" : : "r"(s) : "memory");
    }
#elif defined(_WIN32)
    if (c == 0) {
	SecureZeroMemory(s, n);
    } else {
	volatile unsigned char *p = s;

	while (n--)
	    *p++ = c;
    }
#elif defined(__GNUC__)
    /* The barrier keeps the compiler from eliding the memset as a dead store */
    memset(s, c, n);
    __asm__ __volatile__("" : : "r"(s) : "memory");
#else
    volatile unsigned char *p = s;

    while (n--)
	*p++ = c;
#endif

    return 0;
}
