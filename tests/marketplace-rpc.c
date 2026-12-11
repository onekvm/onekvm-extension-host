/* Run on a private D-Bus with DBUS_SYSTEM_BUS_ADDRESS set. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <systemd/sd-bus.h>
#include <unistd.h>

int onekvm_host_serve(void *host);
int onekvm_cli_host_simple(const char *method, const char *id, uint64_t revision,
                           int manager_fd, char **err);
int onekvm_cli_host_apply_config(const char *id, uint64_t revision, const char *settings,
                                 char **keys, size_t nkeys, int manager_fd, char **err);
int onekvm_cli_host_invoke(const char *id, const char *method, const char *request,
                          char **response, char **err);

static int started[2], resume_job[2];
static char lock_path[] = "/tmp/onekvm-marketplace-rpc-XXXXXX";
static atomic_bool background_install;

static int check_lock(int manager_fd) {
    int fd = manager_fd >= 0 ? manager_fd : open(lock_path, O_RDWR | O_CLOEXEC);
    assert(fd >= 0);
    int result = flock(fd, LOCK_EX | LOCK_NB);
    int err = errno;
    if (manager_fd < 0)
        close(fd);
    return result < 0 && err == EWOULDBLOCK ? 1 : result;
}

int onekvm_host_apply_config(void *host, const char *id, uint64_t revision,
                             const char *settings, char **keys, size_t nkeys, int manager_fd,
                             char **err) {
    return check_lock(manager_fd);
}

int onekvm_host_simple(void *host, const char *method, const char *id,
                       uint64_t revision, int manager_fd, char **err) {
    if (manager_fd >= 0) {
        assert(strcmp(method, "DisablePlugin") == 0);
        assert(strcmp(id, "samba") == 0);
        assert(revision == 1);
    }
    return check_lock(manager_fd);
}

int onekvm_host_prewarm(void *host, char **err) { return check_lock(-1); }
int onekvm_host_reconcile_all(void *host, const char *generation, char **err) { return check_lock(-1); }
void onekvm_host_core_lost(void *host) {}
bool onekvm_host_package_install_active(void) { return atomic_load(&background_install); }

int onekvm_host_invoke(void *host, const char *id, const char *method, const char *request,
                       char **response, char **err) {
    if (strcmp(id, "plugin-marketplace") == 0 && strcmp(method, "install_progress") == 0) {
        if (strcmp(request, "\"finish\"") == 0)
            atomic_store(&background_install, false);
        *response = strdup("{}");
        return 0;
    }
    if (strcmp(method, "remove_package") != 0 && strcmp(method, "install_package") != 0) {
        int status = check_lock(-1);
        if (status != 0)
            return status;
        *response = strdup("null");
        return 0;
    }
    assert(strcmp(id, "plugin-marketplace") == 0);
    int fd = open(lock_path, O_RDWR | O_CLOEXEC);
    assert(fd >= 0);
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        int status = errno == EWOULDBLOCK ? 1 : -errno;
        close(fd);
        return status;
    }
    if (strcmp(request, "\"pause\"") == 0) {
        char byte = 0;
        assert(write(started[1], &byte, 1) == 1);
        assert(read(resume_job[0], &byte, 1) == 1);
    }
    if (strcmp(request, "\"background\"") == 0)
        atomic_store(&background_install, true);
    int result = onekvm_cli_host_simple("DisablePlugin", "samba", 1, fd, err);
    if (result == 0)
        result = onekvm_cli_host_apply_config("samba", 1, "{}", NULL, 0, fd, err);
    close(fd);
    if (result != 0)
        return result;
    if (strcmp(request, "\"failure\"") == 0) {
        *err = strdup("package transaction failed");
        return -1;
    }
    *response = strdup("{\"status\":\"ok\"}");
    return 0;
}

#define HOST_NAME "org.onekvm.ExtensionHost1"
#define HOST_PATH "/org/onekvm/ExtensionHost1"
#define HOST_BUSY HOST_NAME ".Error.Busy"

static void expect_busy(sd_bus *bus, const char *method, const char *signature, ...) {
    sd_bus_error error = SD_BUS_ERROR_NULL;
    sd_bus_message *message = NULL;
    assert(sd_bus_message_new_method_call(bus, &message, HOST_NAME, HOST_PATH, HOST_NAME, method) == 0);
    va_list args;
    va_start(args, signature);
    assert(sd_bus_message_appendv(message, signature, args) >= 0);
    va_end(args);
    assert(sd_bus_call(bus, message, 2000000, &error, NULL) < 0);
    assert(sd_bus_error_has_name(&error, HOST_BUSY));
    sd_bus_error_free(&error);
    sd_bus_message_unref(message);
}

static void expect_progress(const char *request) {
    char *response = NULL, *err = NULL;
    assert(onekvm_cli_host_invoke("plugin-marketplace", "install_progress", request, &response, &err) == 0);
    assert(response && strcmp(response, "{}") == 0);
    free(response);
    free(err);
}

static void *paused_package_job(void *unused) {
    char *response = NULL, *err = NULL;
    assert(onekvm_cli_host_invoke("plugin-marketplace", "remove_package", "\"pause\"", &response, &err) == 0);
    assert(response && strcmp(response, "{\"status\":\"ok\"}") == 0);
    free(response);
    free(err);
    return NULL;
}

int main(void) {
    const char *address = getenv("DBUS_SESSION_BUS_ADDRESS");
    assert(address && setenv("DBUS_SYSTEM_BUS_ADDRESS", address, 1) == 0);
    int lock = mkstemp(lock_path);
    assert(lock >= 0 && pipe(started) == 0 && pipe(resume_job) == 0);
    pid_t server = fork();
    assert(server >= 0);
    if (server == 0) {
        close(started[0]);
        close(resume_job[1]);
        _exit(onekvm_host_serve(NULL) != 0);
    }
    close(started[1]);
    close(resume_job[0]);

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
    if (!failed) {
        pthread_t client;
        assert(pthread_create(&client, NULL, paused_package_job, NULL) == 0);
        char byte = 0;
        assert(read(started[0], &byte, 1) == 1);
        expect_busy(bus, "ApplyConfig", "stsas", "samba", UINT64_C(1), "{}", 0);
        const char *simple[] = {
            "ArchiveUpdateData", "CaptureTransaction", "RestoreTransaction", "CheckHealth", "Enable",
            "Disable", "DisablePlugin", "Reconcile", "LoadNetworkModule",
        };
        for (size_t i = 0; i < sizeof(simple) / sizeof(simple[0]); i++)
            expect_busy(bus, simple[i], "st", "samba", UINT64_C(1));
        expect_busy(bus, "Prewarm", "");
        expect_busy(bus, "ReconcileAll", "s", "generation");
        expect_busy(bus, "Invoke", "sss", "other-plugin", "do_write", "null");
        expect_busy(bus, "Invoke", "sss", "plugin-marketplace", "set_source", "null");
        expect_busy(bus, "Invoke", "sss", "plugin-marketplace", "install_package", "null");
        expect_busy(bus, "ManagerApplyConfig", "stsash", "samba", UINT64_C(1), "{}", 0, lock);
        expect_progress("null");
        assert(write(resume_job[1], &byte, 1) == 1);
        assert(pthread_join(client, NULL) == 0);
        assert(sd_bus_call_method(bus, HOST_NAME, HOST_PATH, HOST_NAME,
                                  "ApplyConfig", NULL, NULL, "stsas", "samba", UINT64_C(1), "{}", 0) >= 0);

        /* A separate package job has the manager lock outside this server. */
        assert(flock(lock, LOCK_EX) == 0);
        expect_busy(bus, "ApplyConfig", "stsas", "samba", UINT64_C(1), "{}", 0);
        expect_busy(bus, "Disable", "st", "samba", UINT64_C(1));
        expect_busy(bus, "Invoke", "sss", "other-plugin", "do_write", "null");
        expect_busy(bus, "Invoke", "sss", "plugin-marketplace", "remove_package", "null");
        expect_busy(bus, "Invoke", "sss", "plugin-marketplace", "install_package", "null");
        assert(flock(lock, LOCK_UN) == 0);

        char *response = NULL, *err = NULL;
        assert(onekvm_cli_host_invoke("plugin-marketplace", "install_package", "\"background\"", &response, &err) == 0);
        free(response);
        free(err);
        expect_busy(bus, "ApplyConfig", "stsas", "samba", UINT64_C(1), "{}", 0);
        expect_progress("\"finish\"");
        puts("package operations serialize state changes while progress and manager callbacks remain available");
    }
    sd_bus_unref(bus);
    kill(server, SIGTERM);
    waitpid(server, NULL, 0);
    close(lock);
    unlink(lock_path);
    return failed;
}
