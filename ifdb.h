/*
 * Mach Operating System
 * Copyright (c) 1991,1990 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * Carnegie Mellon requests users of this software to return to
 * your local school or other appropriate location for use except as
 * expressly prohibited by law.
 *
 * THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE CARNEGIE
 * MELLON UNIVERSITY BE LIABLE FOR ANY DAMAGES WHATSOEVER RESULTING
 * FROM THE USE OF THIS SOFTWARE OR OTHERWISE, ARISING OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#ifndef _IFDB_H
#define _IFDB_H

#include <stdio.h>

#include "statement.h"

/* Write the interface database JSON for a subsystem.  The output
   captures everything the generated user stubs pack into a request
   (and the server stubs check): subsystem identity and base,
   per-routine message IDs and sizes, and per-argument IPC types,
   kinds and companion (count/poly/dealloc/servercopy) wiring. */
extern void WriteInterfaceDB(FILE *file, const statement_t *stats);

#endif /* _IFDB_H */
