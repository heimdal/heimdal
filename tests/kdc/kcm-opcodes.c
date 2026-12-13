#include <krb5.h>
#include <heim-ipc.h>
#include "kcm.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static krb5_error_code
call_op(krb5_context context, kcm_operation opcode, const char *name,
        uint16_t mode)
{
    krb5_storage *request, *response;
    krb5_data data;
    heim_idata in, out;
    heim_ipc ipc;
    int32_t status;
    krb5_error_code ret;

    request = krb5_storage_emem();
    if (request == NULL)
        return ENOMEM;
    ret = krb5_store_int8(request, KCM_PROTOCOL_VERSION_MAJOR);
    if (ret == 0)
        ret = krb5_store_int8(request, KCM_PROTOCOL_VERSION_MINOR);
    if (ret == 0)
        ret = krb5_store_int16(request, opcode);
    if (ret == 0)
        ret = krb5_store_stringz(request, name);
    if (ret == 0 && opcode == KCM_OP_CHMOD)
        ret = krb5_store_int16(request, mode);
    if (ret == 0 && opcode == KCM_OP_CHOWN)
        ret = krb5_store_int32(request, (int32_t)getuid() + 1);
    if (ret == 0 && opcode == KCM_OP_CHOWN)
        ret = krb5_store_int32(request, (int32_t)getgid());
    if (ret == 0)
        ret = krb5_storage_to_data(request, &data);
    krb5_storage_free(request);
    if (ret)
        return ret;

    in.length = data.length;
    in.data = data.data;
    ret = heim_ipc_init_context("UNIX:org.h5l.kcm", &ipc);
    if (ret == 0) {
        ret = heim_ipc_call(ipc, &in, &out, NULL);
        heim_ipc_free_context(ipc);
    }
    krb5_data_free(&data);
    if (ret)
        return ret;

    data.length = out.length;
    data.data = out.data;
    response = krb5_storage_from_data(&data);
    ret = response ? krb5_ret_int32(response, &status) : ENOMEM;
    if (response)
        krb5_storage_free(response);
    heim_ipc_free_data(&out);
    return ret ? ret : status;
}

int
main(int argc, char **argv)
{
    krb5_context context;
    krb5_ccache cache;
    krb5_principal principal, found;
    krb5_error_code ret;
    int legacy;
    char name[64];

    if (argc != 2 || (strcmp(argv[1], "legacy") != 0 &&
                      strcmp(argv[1], "disabled") != 0))
        return 2;
    legacy = strcmp(argv[1], "legacy") == 0;
    if (krb5_init_context(&context))
        return 1;
    snprintf(name, sizeof(name), "KCM:%lu:opcode-test", (unsigned long)getuid());
    if (krb5_parse_name(context, "opcode-test@TEST.H5L.SE", &principal) ||
        krb5_cc_resolve(context, name, &cache) ||
        krb5_cc_initialize(context, cache, principal))
        return 1;

    ret = call_op(context, KCM_OP_CHMOD, krb5_cc_get_name(context, cache), 0002);
    if (ret != (legacy ? 0 : KRB5_CC_NOSUPP)) {
        fprintf(stderr, "CHMOD returned %ld\n", (long)ret);
        return 1;
    }
    if (legacy) {
        if (krb5_cc_get_principal(context, cache, &found) == 0)
            return 1;
        ret = call_op(context, KCM_OP_CHMOD, krb5_cc_get_name(context, cache),
                      0600);
        if (ret)
            return 1;
    }
    ret = call_op(context, KCM_OP_CHOWN, krb5_cc_get_name(context, cache), 0);
    if (ret != (legacy ? (getuid() == 0 ? 0 : KRB5_FCC_PERM) :
                         KRB5_CC_NOSUPP)) {
        fprintf(stderr, "CHOWN returned %ld\n", (long)ret);
        return 1;
    }
    if (!legacy || getuid() != 0) {
        ret = krb5_cc_get_principal(context, cache, &found);
        if (ret || !krb5_principal_compare(context, principal, found))
            return 1;
        krb5_free_principal(context, found);
    }
    if (!legacy && getuid() == 0) {
        krb5_ccache other;

        snprintf(name, sizeof(name), "KCM:1:opcode-test");
        if (krb5_cc_resolve(context, name, &other) ||
            krb5_cc_initialize(context, other, principal) != KRB5_CC_BADNAME)
            return 1;
        krb5_cc_close(context, other);
    }
    krb5_cc_destroy(context, cache);
    krb5_free_principal(context, principal);
    krb5_free_context(context);
    return 0;
}
