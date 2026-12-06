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

/*
 * Interface database (-J) backend.
 *
 * Emits one JSON object describing the parsed subsystem so that
 * out-of-tree consumers (e.g. an RPC fuzzer) can synthesize valid
 * requests without re-parsing .defs files or re-deriving MiG's
 * packing rules.  The data comes from the same AST the C stub
 * generators use, after rtCheckRoutine has fixed up sizes, kinds
 * and implicit companion arguments, so it cannot drift from the
 * stubs the build actually compiles.
 *
 * The builder-relevant questions each routine answer must settle:
 *   - request_size/reply_size and whether the size check is the
 *     variadic (<) or fixed (!=) form, plus simple/complex checks;
 *   - which arguments occupy the request body, in order, and which
 *     are header-only (request/reply ports, msg option, wait time);
 *   - for each body argument, its descriptor (name/size/number/
 *     inline/longform/deallocate), its data size and padding, and
 *     how its count/poly/dealloc companions appear in the message;
 *   - whether a variable-size argument counts toward
 *     num_request_var (variadic sizing) and its request position.
 */

#include <stdio.h>

#include "error.h"
#include "global.h"
#include "ifdb.h"
#include "routine.h"
#include "statement.h"
#include "type.h"

static void
json_escape(FILE *file, const char *s)
{
    if (s == strNULL)
	return;
    for (; *s; s++)
    {
	unsigned char c = (unsigned char) *s;

	switch (c)
	{
	  case '"':  fputs("\\\"", file); break;
	  case '\\': fputs("\\\\", file); break;
	  case '\n': fputs("\\n", file); break;
	  case '\r': fputs("\\r", file); break;
	  case '\t': fputs("\\t", file); break;
	  default:
	    if (c < 0x20)
		fprintf(file, "\\u%04x", c);
	    else
		fputc(c, file);
	    break;
	}
    }
}

static void
json_str(FILE *file, const char *s)
{
    fputc('"', file);
    json_escape(file, s);
    fputc('"', file);
}

/* json_bool() returns C-style TRUE/FALSE; JSON wants literals. */
static const char *
json_bool(bool v)
{
    return v ? "true" : "false";
}

/* "MACH_MSG_TYPE_*" string for a msgt_name value.  Polymorphic is
   -1 as an unsigned int; itNameToString only prints numbers, so
   map the symbolic names here and fall back to the numeric form
   (matching what code generators print via itInNameStr). */
static const char *
msg_type_name(u_int name, const_string_t str)
{
    if (name == (u_int) -1)
	return "MACH_MSG_TYPE_POLYMORPHIC";
    if (str != strNULL)
	return str;
    return "";
}

static void
json_ipc_type(FILE *file, const ipc_type_t *it)
{
    fprintf(file, "{\"name\":");
    json_str(file, it->itName);
    fprintf(file, ",\"in_name\":%d,\"in_name_str\":", (int) it->itInName);
    json_str(file, msg_type_name(it->itInName, it->itInNameStr));
    fprintf(file, ",\"out_name\":%d,\"out_name_str\":", (int) it->itOutName);
    json_str(file, msg_type_name(it->itOutName, it->itOutNameStr));
    fprintf(file,
	    ",\"size\":%u,\"number\":%u,\"inline\":%s,\"longform\":%s,"
	    "\"deallocate\":%d,\"struct\":%s,\"string\":%s,"
	    "\"var_array\":%s,\"indefinite\":%s,\"userland_port\":%s,"
	    "\"kernel_port\":%s,"
	    "\"type_size\":%u,\"pad_size\":%u,\"min_type_size\":%u,"
	    "\"alignment\":%u,\"flags\":%u",
	    it->itSize, it->itNumber,
	    json_bool(it->itInLine), json_bool(it->itLongForm),
	    (int) it->itDeallocate,
	    json_bool(it->itStruct), json_bool(it->itString),
	    json_bool(it->itVarArray), json_bool(it->itIndefinite),
	    json_bool(it->itUserlandPort), json_bool(it->itKernelPort),
	    it->itTypeSize, it->itPadSize, it->itMinTypeSize,
	    it->itAlignment, it->itFlags);
    fprintf(file, ",\"user_type\":");
    json_str(file, it->itUserType);
    fprintf(file, ",\"server_type\":");
    json_str(file, it->itServerType);
    fprintf(file, ",\"trans_type\":");
    json_str(file, it->itTransType);
    fprintf(file, ",\"in_trans\":");
    json_str(file, it->itInTrans);
    fprintf(file, ",\"out_trans\":");
    json_str(file, it->itOutTrans);
    fprintf(file, ",\"destructor\":");
    json_str(file, it->itDestructor);
    fprintf(file, ",\"element\":");
    if (it->itElement == itNULL)
	fprintf(file, "null");
    else
	json_ipc_type(file, it->itElement);
    fputc('}', file);
}

static bool
arg_has(const argument_t *arg, arg_kind_t mask)
{
    return akCheck(arg->argKind, mask) != 0;
}

static void
json_arg(FILE *file, const argument_t *arg, bool *first)
{
    const argument_t *parent = arg->argParent;
    const ipc_type_t *it = arg->argType;

    if (!*first)
	fputc(',', file);
    *first = false;

    fprintf(file, "{\"name\":");
    json_str(file, arg->argName);
    fprintf(file, ",\"var_name\":");
    json_str(file, arg->argVarName);
    fprintf(file, ",\"msg_field\":");
    json_str(file, arg->argMsgField);
    fprintf(file, ",\"kind\":%u,\"kind_ident\":%u,\"kind_bits\":%u",
	    arg->argKind, akIdent(arg->argKind),
	    arg->argKind & ~akeBITS);
    fprintf(file, ",\"parent\":");
    if (parent == argNULL)
	fprintf(file, "null");
    else
	json_str(file, parent->argName);
    fprintf(file, ",\"multiplier\":%d", arg->argMultiplier);
    fprintf(file,
	    ",\"in_request\":%s,\"in_reply\":%s,\"send\":%s,\"send_body\":%s,"
	    "\"send_snd\":%s,\"send_rcv\":%s,\"return\":%s,"
	    "\"return_body\":%s,\"return_snd\":%s,\"return_rcv\":%s,"
	    "\"reply_init\":%s,\"request_qc\":%s,\"reply_qc\":%s,"
	    "\"reply_copy\":%s,\"var_needed\":%s,\"destroy\":%s,"
	    "\"variable\":%s,\"indefinite\":%s,\"pointer\":%s,"
	    "\"user_arg\":%s,\"server_arg\":%s",
	    json_bool(arg_has(arg, akbRequest)),
	    json_bool(arg_has(arg, akbReply)),
	    json_bool(arg_has(arg, akbSend)),
	    json_bool(arg_has(arg, akbSendBody)),
	    json_bool(arg_has(arg, akbSendSnd)),
	    json_bool(arg_has(arg, akbSendRcv)),
	    json_bool(arg_has(arg, akbReturn)),
	    json_bool(arg_has(arg, akbReturnBody)),
	    json_bool(arg_has(arg, akbReturnSnd)),
	    json_bool(arg_has(arg, akbReturnRcv)),
	    json_bool(arg_has(arg, akbReplyInit)),
	    json_bool(arg_has(arg, akbRequestQC)),
	    json_bool(arg_has(arg, akbReplyQC)),
	    json_bool(arg_has(arg, akbReplyCopy)),
	    json_bool(arg_has(arg, akbVarNeeded)),
	    json_bool(arg_has(arg, akbDestroy)),
	    json_bool(arg_has(arg, akbVariable)),
	    json_bool(arg_has(arg, akbIndefinite)),
	    json_bool(arg_has(arg, akbPointer)),
	    json_bool(arg_has(arg, akbUserArg)),
	    json_bool(arg_has(arg, akbServerArg)));
    fprintf(file,
	    ",\"longform_arg\":%s,\"servercopy\":%s,\"countinout\":%s,"
	    "\"deallocate_arg\":%d,\"flags\":%u,"
	    "\"request_pos\":%d,\"reply_pos\":%d,"
	    "\"byref_user\":%s,\"byref_server\":%s",
	    json_bool(arg->argLongForm), json_bool(arg->argServerCopy),
	    json_bool(arg->argCountInOut), (int) arg->argDeallocate,
	    arg->argFlags, arg->argRequestPos, arg->argReplyPos,
	    json_bool(arg->argByReferenceUser),
	    json_bool(arg->argByReferenceServer));
    fprintf(file, ",\"ipc_type\":");
    if (it == itNULL)
	fprintf(file, "null");
    else
	json_ipc_type(file, it);
    fprintf(file, ",\"companions\":{");
    fprintf(file, "\"count\":");
    if (arg->argCount == argNULL)
	fprintf(file, "null");
    else
	json_str(file, arg->argCount->argName);
    fprintf(file, ",\"countinout\":");
    if (arg->argCInOut == argNULL)
	fprintf(file, "null");
    else
	json_str(file, arg->argCInOut->argName);
    fprintf(file, ",\"poly\":");
    if (arg->argPoly == argNULL)
	fprintf(file, "null");
    else
	json_str(file, arg->argPoly->argName);
    fprintf(file, ",\"dealloc\":");
    if (arg->argDealloc == argNULL)
	fprintf(file, "null");
    else
	json_str(file, arg->argDealloc->argName);
    fprintf(file, ",\"servercopy\":");
    if (arg->argSCopy == argNULL)
	fprintf(file, "null");
    else
	json_str(file, arg->argSCopy->argName);
    fprintf(file, "}}");
}

static void
json_routine(FILE *file, const routine_t *rt, bool *first)
{
    const argument_t *arg;
    bool arg_first = true;

    if (!*first)
	fputc(',', file);
    *first = false;

    fprintf(file, "{\"name\":");
    json_str(file, rt->rtName);
    fprintf(file,
	    ",\"kind\":");
    json_str(file, rtRoutineKindToStr(rt->rtKind));
    fprintf(file,
	    ",\"number\":%u,\"request_id\":%u,\"reply_id\":%u,"
	    "\"one_way\":%s,\"request_size\":%u,\"reply_size\":%u,"
	    "\"num_request_var\":%d,\"num_reply_var\":%d,"
	    "\"max_request_pos\":%d,\"max_reply_pos\":%d,"
	    "\"no_reply_args\":%s",
	    rt->rtNumber,
	    SubsystemBase + rt->rtNumber,
	    rt->rtOneWay ? 0 : SubsystemBase + rt->rtNumber + 100,
	    json_bool(rt->rtOneWay),
	    rt->rtRequestSize, rt->rtReplySize,
	    rt->rtNumRequestVar, rt->rtNumReplyVar,
	    rt->rtMaxRequestPos, rt->rtMaxReplyPos,
	    json_bool(rt->rtNoReplyArgs));
    fprintf(file,
	    ",\"request_variadic\":%s,"
	    "\"simple_fixed_request\":%s,\"simple_send_request\":%s,"
	    "\"simple_check_request\":%s,\"simple_receive_request\":%s,"
	    "\"simple_fixed_reply\":%s,\"simple_send_reply\":%s,"
	    "\"simple_check_reply\":%s,\"simple_receive_reply\":%s",
	    json_bool(rt->rtNumRequestVar > 0),
	    json_bool(rt->rtSimpleFixedRequest),
	    json_bool(rt->rtSimpleSendRequest),
	    json_bool(rt->rtSimpleCheckRequest),
	    json_bool(rt->rtSimpleReceiveRequest),
	    json_bool(rt->rtSimpleFixedReply),
	    json_bool(rt->rtSimpleSendReply),
	    json_bool(rt->rtSimpleCheckReply),
	    json_bool(rt->rtSimpleReceiveReply));
    fprintf(file, ",\"user_name\":");
    json_str(file, rt->rtUserName);
    fprintf(file, ",\"server_name\":");
    json_str(file, rt->rtServerName);
    fprintf(file, ",\"distinguished\":{");
    fprintf(file, "\"request_port\":");
    if (rt->rtRequestPort == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtRequestPort->argName);
    fprintf(file, ",\"user_reply_port\":");
    if (rt->rtUReplyPort == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtUReplyPort->argName);
    fprintf(file, ",\"server_reply_port\":");
    if (rt->rtSReplyPort == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtSReplyPort->argName);
    fprintf(file, ",\"retcode\":");
    if (rt->rtRetCode == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtRetCode->argName);
    fprintf(file, ",\"return\":");
    if (rt->rtReturn == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtReturn->argName);
    fprintf(file, ",\"wait_time\":");
    if (rt->rtWaitTime == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtWaitTime->argName);
    fprintf(file, ",\"msg_option\":");
    if (rt->rtMsgOption == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtMsgOption->argName);
    fprintf(file, ",\"msg_seqno\":");
    if (rt->rtMsgSeqno == argNULL)
	fprintf(file, "null");
    else
	json_str(file, rt->rtMsgSeqno->argName);
    fprintf(file, "}");
    fprintf(file, ",\"args\":[");
    for (arg = rt->rtArgs; arg != argNULL; arg = arg->argNext)
	json_arg(file, arg, &arg_first);
    fprintf(file, "]}");
}

void
WriteInterfaceDB(FILE *file, const statement_t *stats)
{
    const statement_t *stat;
    bool first = true;

    fprintf(file,
	    "{\"subsystem\":");
    json_str(file, SubsystemName);
    fprintf(file,
	    ",\"base\":%u,\"kernel_user\":%s,\"kernel_server\":%s,"
	    "\"complex_alignof\":%zd,\"routines\":[",
	    SubsystemBase, json_bool(IsKernelUser),
	    json_bool(IsKernelServer), complex_alignof);

    for (stat = stats; stat != stNULL; stat = stat->stNext)
	if (stat->stKind == skRoutine)
	    json_routine(file, stat->stRoutine, &first);

    fprintf(file, "]}\n");
}
