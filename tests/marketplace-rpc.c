/* Run on a private D-Bus with DBUS_SYSTEM_BUS_ADDRESS set. */
#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <systemd/sd-bus.h>
#include <unistd.h>

int onekvm_host_serve(void *host);
int onekvm_cli_host_simple(const char *method, const char *id, uint64_t revision, char **err);
int onekvm_cli_host_invoke(const char *id, const char *method, const char *request,
                          char **response, char **err);

int onekvm_host_apply_config(void *host, const char *id, uint64_t revision,
                             const char *settings, char **keys, size_t nkeys, char **err) {
    return -1;
}

int onekvm_host_simple(void *host, const char *method, const char *id,
                       uint64_t revision, char **err) {
    assert(strcmp(method, "DisablePlugin") == 0);
    assert(strcmp(id, "samba") == 0);
    assert(revision == 1);
    return 0;
}

int onekvm_host_prewarm(void *host, char **err) { return 0; }
int onekvm_host_reconcile_all(void *host, const char *generation, char **err) { return 0; }
void onekvm_host_core_lost(void *host) {}

int onekvm_host_invoke(void *host, const char *id, const char *method, const char *request,
                       char **response, char **err) {
    assert(strcmp(id, "plugin-marketplace") == 0);
    if (strcmp(method, "remove_package") != 0 && strcmp(method, "install_package") != 0) {
        *response = strdup("null");
        return 0;
    }
    int result = onekvm_cli_host_simple("DisablePlugin", "samba", 1, err);
    if (result != 0)
        return result;
    if (strcmp(request, "\"failure\"") == 0) {
        *err = strdup("package transaction failed");
        return -1;
    }
    *response = strdup("{\"status\":\"ok\"}");
    return 0;
}

int main(void) {
    const char *address = getenv("DBUS_SESSION_BUS_ADDRESS");
    assert(address && setenv("DBUS_SYSTEM_BUS_ADDRESS", address, 1) == 0);
    pid_t server = fork();
    assert(server >= 0);
    if (server == 0)
        _exit(onekvm_host_serve(NULL) != 0);

    sd_bus *bus = NULL;
    assert(sd_bus_open_system(&bus) == 0);
    int ready = 0;
    for (int i = 0; i < 100 && !ready; ++i) {
        sd_bus_creds *credentials = NULL;
        ready = sd_bus_get_name_creds(bus, "org.onekvm.ExtensionHost1", SD_BUS_CREDS_UNIQUE_NAME, &credentials) >= 0;
        sd_bus_creds_unref(credentials);
        if (!ready)
            usleep(20000);
    }
    sd_bus_unref(bus);
    int failed = !ready;
    const char *methods[] = { "remove_package", "install_package", "remove_package" };
    for (int i = 0; !failed && i < 3; ++i) {
        char *response = NULL, *err = NULL;
        bool expect_failure = i == 2;
        int result = onekvm_cli_host_invoke("plugin-marketplace", methods[i],
                                           expect_failure ? "\"failure\"" : "null",
                                           &response, &err);
        if (expect_failure) {
            failed = result == 0 || !err || strcmp(err, "package transaction failed") != 0;
        } else {
            failed = result != 0 || !response || strcmp(response, "{\"status\":\"ok\"}") != 0;
        }
        printf("%s: %s\n", methods[i], failed ? (err ? err : "unexpected reply") : "passed");
        free(response);
        free(err);
    }
    kill(server, SIGTERM);
    waitpid(server, NULL, 0);
    return failed;
}
