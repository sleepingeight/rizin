// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>

#if CC_SUPPORTS_W_ENUM_COMPARE
#pragma GCC diagnostic ignored "-Wenum-compare"
#endif

#ifdef CC_SUPPORTS_W_ENUM_CONVERION
#pragma GCC diagnostic ignored "-Wenum-conversion"
#endif

#define CAPSTONE_SYSTEMZ_COMPAT_HEADER
#include <capstone/capstone.h>

typedef struct {
	cs_mode omode;
	int obits;
	csh handle;
	cs_insn *insn;
} CapstoneContext;

/**
 * \brief Disassemble one instruction into the context's reused cs_insn.
 *
 * Capstone's cs_disasm() heap-allocates the instruction (and its detail) on
 * every call. Reusing a single cs_insn via cs_disasm_iter() avoids that in the
 * hot disassembly path. The returned instruction is owned by \p ctx and stays
 * valid until the next call on the same context.
 */
static inline cs_insn *capstone_disasm_one(CapstoneContext *ctx, const ut8 *buf, size_t len, ut64 addr) {
	if (!ctx->insn) {
		ctx->insn = cs_malloc(ctx->handle);
		if (!ctx->insn) {
			return NULL;
		}
	}
	const ut8 *code = buf;
	size_t size = len;
	ut64 address = addr;
	return cs_disasm_iter(ctx->handle, &code, &size, &address, ctx->insn) ? ctx->insn : NULL;
}

/**
 * \brief Frees the reused cs_insn of \p ctx, if any.
 *
 * Must be called before the Capstone handle is closed or reopened.
 */
static inline void capstone_free_insn(CapstoneContext *ctx) {
	if (ctx->insn) {
		cs_free(ctx->insn, 1);
		ctx->insn = NULL;
	}
}

#define CAPSTONE_PLUGIN_INIT(name) \
	static bool name##_init(void **user) { \
		CapstoneContext *ctx = RZ_NEW0(CapstoneContext); \
		if (!ctx) { \
			return false; \
		} \
		ctx->omode = -1; \
		ctx->handle = 0; \
		*user = ctx; \
		return true; \
	}

#define CAPSTONE_PLUGIN_FINI(name) \
	static bool name##_fini(void *p) { \
		if (!p) { \
			return true; \
		} \
		CapstoneContext *ctx = (CapstoneContext *)p; \
\
		capstone_free_insn(ctx); \
		if (ctx->handle) { \
			cs_close(&ctx->handle); \
		} \
		free(ctx); \
		return true; \
	}

#define CAPSTONE_PLUGIN_MNEMONICS(name) \
	static char *name##_mnemonics(const RzAsm *a, int id, bool json) { \
		if (!a->plugin_data) { \
			return NULL; \
		} \
		CapstoneContext *ctx = (CapstoneContext *)a->plugin_data; \
		int i; \
		a->cur->disassemble(a, NULL, NULL, -1); \
		if (id != -1) { \
			const char *vname = cs_insn_name(ctx->handle, id); \
			if (json) { \
				return vname ? rz_str_newf("[\"%s\"]\n", vname) : NULL; \
			} \
			return rz_str_dup(vname); \
		} \
		RzStrBuf *buf = rz_strbuf_new(""); \
		if (json) { \
			rz_strbuf_append(buf, "["); \
		} \
		for (i = 1;; i++) { \
			const char *op = cs_insn_name(ctx->handle, i); \
			if (!op) { \
				break; \
			} \
			if (json) { \
				rz_strbuf_append(buf, "\""); \
			} \
			rz_strbuf_append(buf, op); \
			if (json) { \
				if (cs_insn_name(ctx->handle, i + 1)) { \
					rz_strbuf_append(buf, "\","); \
				} else { \
					rz_strbuf_append(buf, "\"]\n"); \
				} \
			} else { \
				rz_strbuf_append(buf, "\n"); \
			} \
		} \
		return rz_strbuf_drain(buf); \
	}

#define CAPSTONE_DEFINE_PLUGIN_FUNCTIONS(name) \
	CAPSTONE_PLUGIN_INIT(name) \
	CAPSTONE_PLUGIN_FINI(name) \
	CAPSTONE_PLUGIN_MNEMONICS(name)
