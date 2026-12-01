// SPDX-License-Identifier: Apache-2.0
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <solv/pool.h>
#include <solv/poolarch.h>
#include <solv/evr.h>
#include <solv/repo.h>
#include <solv/repo_rpmmd.h>
#include <solv/solver.h>
#include <solv/solvversion.h>
#if !defined(LIBSOLV_FEATURE_COMPLEX_DEPS) || !defined(LIBSOLVEXT_FEATURE_RPMMD)
#error Build libsolv with ENABLE_RPMMD and ENABLE_COMPLEX_DEPS.
#endif

// Every handle has its own RPM universe, jobs, and result. No global state.
typedef struct {
    Pool *pool;
    Repo *installed;
    Repo *available;
    Solver *solver;
    Transaction *transaction;
    Queue jobs;
    Queue rules;
} Preview;

Preview *rhm_new(const char *arch) {
    Preview *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->pool = pool_create();
    pool_setarch(ctx->pool, arch);
    pool_set_flag(ctx->pool, POOL_FLAG_IMPLICITOBSOLETEUSESCOLORS, 1);
    pool_set_flag(ctx->pool, POOL_FLAG_OBSOLETEUSESCOLORS, 1);
    pool_set_flag(ctx->pool, POOL_FLAG_IMPLICITOBSOLETEUSESPROVIDES, 0);
    ctx->installed = repo_create(ctx->pool, "@System");
    ctx->available = repo_create(ctx->pool, "snapshot");
    pool_set_installed(ctx->pool, ctx->installed);
    queue_init(&ctx->jobs);
    queue_init(&ctx->rules);
    return ctx;
}

void rhm_free(Preview *ctx) {
    if (ctx->transaction) transaction_free(ctx->transaction);
    if (ctx->solver) solver_free(ctx->solver);
    queue_free(&ctx->jobs);
    queue_free(&ctx->rules);
    pool_free(ctx->pool);
    free(ctx);
}

int rhm_load(Preview *ctx, int installed, int filelists,
             const unsigned char *bytes, size_t len) {
    Repo *repo = installed ? ctx->installed : ctx->available;
    // Mode "r" never writes through this pointer or owns the caller's buffer.
    FILE *fp = fmemopen((void *)bytes, len, "r");
    if (!fp) return -1;
    int rc = repo_add_rpmmd(repo, fp, NULL, filelists ? REPO_EXTEND_SOLVABLES : 0);
    fclose(fp);
    return rc;
}

int rhm_end(Preview *ctx) { return ctx->pool->nsolvables; }

// Valid until the pool is freed. No temporary strings cross the ABI.
int rhm_package(Preview *ctx, Id id, const char **name, const char **evr, const char **arch) {
    Solvable *s = pool_id2solvable(ctx->pool, id);
    if (!s->repo) return 0;
    *name = pool_id2str(ctx->pool, s->name);
    *evr = pool_id2str(ctx->pool, s->evr);
    *arch = pool_id2str(ctx->pool, s->arch);
    return s->repo == ctx->installed ? 1 : 2;
}

void rhm_drop_package(Preview *ctx, Id id) {
    Solvable *s = pool_id2solvable(ctx->pool, id);
    repo_free_solvable(s->repo, id, 0);
}

void rhm_update(Preview *ctx, Id id) {
    queue_push2(&ctx->jobs, SOLVER_UPDATE | SOLVER_SOLVABLE | SOLVER_FORCEBEST, id);
}

void rhm_install_target(Preview *ctx, Id id) {
    queue_push2(&ctx->jobs, SOLVER_INSTALL | SOLVER_SOLVABLE, id);
}

int rhm_compatible(Preview *ctx, Id id) {
    return pool_arch2score(ctx->pool, ctx->pool->solvables[id].arch) != 0;
}

void rhm_multiversion(Preview *ctx, Id id) {
    queue_push2(&ctx->jobs, SOLVER_MULTIVERSION | SOLVER_SOLVABLE, id);
}

int rhm_compare_versions(Preview *ctx, const char *a, const char *b) {
    return pool_evrcmp_str(ctx->pool, a, b, EVRCMP_COMPARE);
}

int rhm_cmp(Preview *ctx, Id a, Id b) {
    return pool_evrcmp(ctx->pool, ctx->pool->solvables[a].evr,
                      ctx->pool->solvables[b].evr, EVRCMP_COMPARE);
}

int rhm_cmp_evr(Preview *ctx, Id id, const char *evr) {
    const char *pkg_evr = pool_id2str(ctx->pool, ctx->pool->solvables[id].evr);
    return pool_evrcmp_str(ctx->pool, pkg_evr, evr, EVRCMP_COMPARE);
}

void rhm_fileprovides(Preview *ctx) { pool_addfileprovides(ctx->pool); }

int rhm_solve(Preview *ctx, int erase) {
    pool_createwhatprovides(ctx->pool);
    ctx->solver = solver_create(ctx->pool);
    solver_set_flag(ctx->solver, SOLVER_FLAG_ALLOW_VENDORCHANGE, 1);
    solver_set_flag(ctx->solver, SOLVER_FLAG_YUM_OBSOLETES, 1);
    solver_set_flag(ctx->solver, SOLVER_FLAG_ALLOW_UNINSTALL, erase);
    int rc = solver_solve(ctx->solver, &ctx->jobs);
    if (rc != 0) {
        int problems = (int)solver_problem_count(ctx->solver);
        return rc > 0 && problems > 0 ? problems : -1;
    }
    ctx->transaction = solver_create_transaction(ctx->solver);
    return ctx->transaction ? 0 : -1;
}

int rhm_rules(Preview *ctx, Id problem) {
    queue_empty(&ctx->rules);
    solver_findallproblemrules(ctx->solver, problem, &ctx->rules);
    return ctx->rules.count;
}

const char *rhm_rule(Preview *ctx, int index, int *kind) {
    Id source = 0, target = 0, dep = 0;
    SolverRuleinfo type = solver_ruleinfo(ctx->solver, ctx->rules.elements[index],
                                          &source, &target, &dep);
    *kind = type;
    return solver_problemruleinfo2str(ctx->solver, type, source, target, dep);
}

int rhm_steps(Preview *ctx) { return ctx->transaction ? ctx->transaction->steps.count : -1; }

const char *rhm_step(Preview *ctx, int index, Id *pkg) {
    *pkg = ctx->transaction->steps.elements[index];
    int mode = SOLVER_TRANSACTION_SHOW_OBSOLETES | SOLVER_TRANSACTION_SHOW_ALL |
               SOLVER_TRANSACTION_CHANGE_IS_REINSTALL;
    if (ctx->pool->solvables[*pkg].repo != ctx->installed)
        mode |= SOLVER_TRANSACTION_SHOW_ACTIVE;
    switch (transaction_type(ctx->transaction, *pkg, mode)) {
        case SOLVER_TRANSACTION_INSTALL:
        case SOLVER_TRANSACTION_MULTIINSTALL: return "install";
        case SOLVER_TRANSACTION_UPGRADE: return "upgrade";
        case SOLVER_TRANSACTION_DOWNGRADE: return "downgrade";
        case SOLVER_TRANSACTION_REINSTALL:
        case SOLVER_TRANSACTION_MULTIREINSTALL: return "reinstall";
        case SOLVER_TRANSACTION_ERASE: return "remove";
        case SOLVER_TRANSACTION_UPGRADED: return "upgraded";
        case SOLVER_TRANSACTION_DOWNGRADED: return "downgraded";
        case SOLVER_TRANSACTION_REINSTALLED: return "reinstalled";
        case SOLVER_TRANSACTION_OBSOLETED: return "obsoleted";
        case SOLVER_TRANSACTION_OBSOLETES: return "install";
        default: return NULL;
    }
}

// Mark non-modular providers of names owned by active module artifacts.
void rhm_shadowed(Preview *ctx, const char *name, unsigned char *mask) {
    Pool *pool = ctx->pool;
    Id dep = pool_str2id(pool, name, 0);
    if (!dep) return;
    Id p, pp;
    FOR_PROVIDES(p, pp, dep) { mask[p] = 1; }
}

void rhm_index(Preview *ctx) { pool_createwhatprovides(ctx->pool); }
void rhm_unindex(Preview *ctx) { pool_freewhatprovides(ctx->pool); }

// DNF versionlock also excludes packages which obsolete an allowed version.
void rhm_obsoleters(Preview *ctx, Id locked_id, unsigned char *mask) {
    Queue matches;
    queue_init(&matches);
    pool_whatmatchessolvable(ctx->pool, SOLVABLE_OBSOLETES, locked_id, &matches, 0);
    for (int i = 0; i < matches.count; ++i) mask[matches.elements[i]] = 1;
    queue_free(&matches);
}
