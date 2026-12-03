#include "a53_transport.h"
#include "fpkg_bootstrap_common.h"
#include <ps5/klog.h>
#include "fpkg_msgbuf_layout.h"
#include "fpkg_msgbuf_profile.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include "utils.h"


#define DECI5S_MAGIC        0x73354450U
#define DECI5S_SRC_KERNEL   0x80FF0180U
#define DECI5S_DST_MP4      0x80FF0201U
#define DECI5S_PROTO_SDBGP  0x20000201U
#define DECI5S_DCMP         0x18U
#define SDBGP_READ_MEMORY       0x01040021U
#define SDBGP_GET_MSGBUF        0x01190201U
#define SDBGP_GET_BACKTRACE     0x01050030U
#define SDBGP_RES_GET_BACKTRACE 0x02050030U
#define SDBGP_WRITE_MEMORY      0x01040031U
#define SDBGP_GET_CONF          0x01010010U
#define SDBGP_RES_READ_MEMORY   0x02040021U
#define SDBGP_RES_WRITE_MEMORY  0x02040032U
#define SDBGP_RES_GET_CONF      0x02010010U
#define SDBGP_MAX_WRITE_CHUNK   0x10000U
#define SDBGP_BATCH_READ_MAX    20U
#define SDBGP_MIXED_WRITE_MAX   10U
#define SDBGP_MIXED_ITEM_MAX    0x100U
#define SDBGP_BATCH_SCAN_CAP    0x4000U

#define SYSCORE_AUTH_ID      0x4800000000000007ULL
#define MEM_TYPE_PA_TO_EL3   0x020000U
#define MP4_COREDUMP_CMD     0x20303000U
_Static_assert((MP4_COREDUMP_CMD & 0xfffU) == 0,
               "C2P command type must leave generation bits clear");
#define IOCTL_START          0x800c410bU
#define IOCTL_FINISH         0x8008410fU
#define IOCTL_ALTER_STATE    0x40184115U

struct deci5s_hdr {
    uint32_t magic, self_size, packet_size;
    uint32_t src, dst, protocol_id, attr, user_data;
    uint64_t timestamp;
};

struct deci5s_cmd_hdr {
    struct deci5s_hdr header;
    uint32_t dcmp, code;
    uint32_t sequence_no, packet_no;
    uint32_t attr;
    uint32_t num_commands;
};

struct deci5s_mem_arg {
    uint32_t self_size;
    uint32_t access_size : 8, mem_type : 24;
    uint64_t addr, size;
};

struct sdbgp_command {
    uint32_t self_size;
    uint32_t total_size;
    uint32_t type;
    uint32_t flags;
    uint32_t command_no;
    uint32_t packet_no;
};

struct sdbgp_read_command {
    struct sdbgp_command common;
    uint32_t reserved;
    uint32_t n_args;
};

struct sdbgp_write_command {
    struct sdbgp_command common;
    uint32_t pid;
    uint32_t tid;
    uint32_t n_args;
    uint32_t padding;
};

struct sdbgp_read_result {
    uint32_t self_size;
    uint32_t access_and_type;
    uint64_t addr;
    uint64_t requested;
    uint64_t transferred;
    uint32_t status;
    uint32_t padding;
};

struct sdbgp_packet_result {
    uint64_t buffer;
    uint32_t buffer_size;
    uint32_t sequence_no;
    uint32_t response_offset;
};

struct sdbgp_response_view {
    size_t packet_offset;
    size_t commands_offset;
    size_t packet_end;
    uint32_t command_count;
};

_Static_assert(sizeof(struct deci5s_hdr) == 0x28, "DECI5S header ABI");
_Static_assert(sizeof(struct deci5s_cmd_hdr) == 0x40, "SDBGP outer ABI");
_Static_assert(sizeof(struct sdbgp_command) == 0x18, "SDBGP command ABI");
_Static_assert(sizeof(struct sdbgp_read_command) == 0x20,
               "SDBGP read ABI");
_Static_assert(sizeof(struct sdbgp_write_command) == 0x28,
               "SDBGP write ABI");
_Static_assert(sizeof(struct sdbgp_read_result) == 0x28,
               "SDBGP result ABI");

struct mailbox_layout {
    uint32_t state;
    uint32_t flags;
    uint32_t size;
    uint32_t iommu;
    uint32_t buffer;
};

static const struct mailbox_layout g_mailbox_layouts[] = {
    /* 1.x, 2.x, 3.x, 4.x, 5.x-6.x, and 7.x-11.40. */
    {0x4c4U, 0x4c8U, 0x4d0U, 0x4d8U, 0x4e0U},
    {0x4d4U, 0x4d8U, 0x4e0U, 0x4e8U, 0x4f0U},
    {0x4dcU, 0x4e4U, 0x518U, 0x520U, 0x528U},
    {0x4e4U, 0x4ecU, 0x520U, 0x528U, 0x530U},
    {0x4e4U, 0x4ecU, 0x5e0U, 0x5e8U, 0x5f0U},
    {0x4ecU, 0x4f4U, 0x6a8U, 0x6b0U, 0x6b8U},
};

static int parse_read_response(const uint8_t *raw, size_t raw_size,
                               size_t response_offset,
                               uint32_t sequence_no,
                               uint32_t response_command_count,
                               uint32_t command_number,
                               uint64_t expected_address,
                               uint32_t expected_size, void *destination);

extern uint64_t sceKernelReadTsc(void);

static int g_initialized;
static enum fpkg_target_type g_target = FPKG_TARGET_RETAIL;
static uint64_t g_mp4sc;
static uint64_t g_zcn_bar2;
static uint64_t g_state_addr;
static uint64_t g_flags_addr;
static uint64_t g_buffer_slot;
static uint64_t g_iommu_slot;
static uint64_t g_size_slot;
static int g_persistent;
static int g_batch;
static int g_mixed_io;
static int g_transport_fd = -1;
static int g_transport_kq = -1;
static int g_atexit_registered;
static uint64_t g_transactions;
static uint64_t g_transport_opens;
static uint64_t g_elapsed_ticks;
static int g_lane0_publication_uncertain;
static int g_critical_notification_sent;
static int direct_lane_layout_supported(void);

void fpkg_critical_notifications_reset(void) {
    g_critical_notification_sent = 0;
}

int fpkg_has_critical_notification(void) {
    return g_critical_notification_sent;
}

void fpkg_notify_critical(const char *format, ...) {
    char message[512];
    va_list args;
    va_start(args, format);
    (void)vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    klog_printf("kstuff-ng: fpkg: %s\n", message);
    if (g_critical_notification_sent)
        return;
    g_critical_notification_sent = 1;
    notify("%s", message);
}

static uint32_t kread32(uint64_t address) {
    uint32_t value = 0;
    (void)kernel_copyout(address, &value, sizeof(value));
    return value;
}

static uint64_t kread64(uint64_t address) {
    uint64_t value = 0;
    (void)kernel_copyout(address, &value, sizeof(value));
    return value;
}

static int kread32_checked(uint64_t address, uint32_t *value) {
    if (!value)
        return -1;
    *value = 0;
    return kernel_copyout(address, value, sizeof(*value));
}

static int kread64_checked(uint64_t address, uint64_t *value) {
    if (!value)
        return -1;
    *value = 0;
    return kernel_copyout(address, value, sizeof(*value));
}

static int kwrite32(uint64_t address, uint32_t value) {
    return kernel_copyin(&value, address, sizeof(value));
}

static void report_transport_failure(const char *transport,
                                     uint64_t transaction,
                                     const char *stage, int result,
                                     int submitted, uint32_t request,
                                     uint32_t command,
                                     uint32_t shadow_offset) {
    uint32_t state = 0;
    uint32_t flags = 0;
    uint32_t current_request = 0;
    uint32_t current_shadow = 0;

    klog_printf("kstuff-ng: fpkg: [!] A53 %s transaction #%lu failed: stage=%s result=%d "
           "submitted=%d request=%u command=0x%08x\n",
           transport, (unsigned long)transaction, stage, result,
           submitted, request, command);
    if (submitted)
        fpkg_notify_critical(
            "[!] CRITICAL FPKG install error: A53 %s transaction #%lu "
            "failed after submission at %s (result=%d); patch state must be rechecked",
            transport, (unsigned long)transaction, stage, result);
    if (!g_initialized || !g_state_addr || !g_flags_addr || !g_mp4sc ||
        kread32_checked(g_state_addr, &state) != 0 ||
        kread32_checked(g_flags_addr, &flags) != 0 ||
        kread32_checked(g_mp4sc + 0x160, &current_request) != 0 ||
        kread32_checked(g_mp4sc + shadow_offset, &current_shadow) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] A53 mailbox failure snapshot is unavailable\n");
        return;
    }
    klog_printf("kstuff-ng: fpkg: [!] A53 mailbox failure snapshot: state=0x%08x "
           "flags=0x%08x request=%u shadow=0x%08x\n",
           state, flags, current_request, current_shadow);
}

/* Bits 7:0 are the C2P generation, not part of the command type.  Reusing
 * generation zero makes msi_write_c2p_ack reject the ACK once that core has
 * handled any newer command.  The dump softc request counter advances once
 * per submission and naturally provides the required byte, including wrap. */
static uint32_t coredump_command(uint32_t request) {
    return (MP4_COREDUMP_CMD & 0xfffff000U) | (request & 0xffU);
}

static uint64_t swap_auth(uint64_t auth_id) {
    pid_t pid = getpid();
    uint64_t original = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, auth_id);
    return original;
}

static uint32_t access_size(uint64_t address, uint32_t length) {
    uint32_t combined = (uint32_t)address | length;
    if (combined & 1U) return 1;
    if (combined & 2U) return 3;
    if (combined & 4U) return 4;
    if (combined & 8U) return 5;
    return 6;
}

static uint32_t round_up_8(uint32_t value) {
    return (value + 7U) & ~7U;
}


static int find_mp4_device(void) {
    uint64_t bus = KERNEL_ADDRESS_BUS_DATA_DEVICES;
    if (!bus) {
        klog_printf("kstuff-ng: fpkg: [!] kernel bus_data_devices address is unavailable\n");
        return -1;
    }
    uint64_t device = kread64(bus);
    if (!device) {
        klog_printf("kstuff-ng: fpkg: [!] bus_data_devices is empty\n");
        return -1;
    }

    while (device) {
        uint64_t nameunit = kread64(device + 0x58);
        if (nameunit && kread32(nameunit) == 0x3034706dU) {
            g_mp4sc = kread64(device + 0x88);
            uint64_t bar2_resource = kread64(g_mp4sc + 0x18);
            g_zcn_bar2 = kread64(bar2_resource + 0x10);
            return 0;
        }
        device = kread64(device + 0x18);
    }
    klog_printf("kstuff-ng: fpkg: [!] MP4 device was not found\n");
    return -1;
}

static int initialize_mailbox(void) {
    const char *path = "/dev/mp4/dump";
    uint64_t original_auth = swap_auth(SYSCORE_AUTH_ID);
    int result = -1;
    int fd = -1;
    int kq = -1;
    int started = 0;
    uint8_t mp4_snapshot[0x1000];

    if (revoke(path) < 0)
        klog_printf("kstuff-ng: fpkg: [!] revoke %s: %s (errno=%d)\n",
               path, strerror(errno), errno);

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        klog_printf("kstuff-ng: fpkg: [!] open %s: %s (errno=%d)\n",
               path, strerror(errno), errno);
        goto out;
    }
    kq = kqueue();
    if (kq < 0) {
        klog_perror("kstuff-ng: fpkg: [!] kqueue");
        goto out;
    }

    struct kevent event;
    EV_SET(&event, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &event, 1, NULL, 0, NULL) < 0) {
        klog_perror("kstuff-ng: fpkg: [!] kevent register");
        goto out;
    }

    uint32_t context[6] = {12, 0, 0, 0, 0, 0};
    if (ioctl(fd, IOCTL_START, context) < 0) {
        klog_perror("kstuff-ng: fpkg: [!] ioctl START");
        goto out;
    }
    started = 1;

    struct timespec timeout = {10, 0};
    int events = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (events <= 0 || (event.flags & EV_ERROR) != 0) {
        if (events == 0)
            klog_printf("kstuff-ng: fpkg: [!] timeout waiting for the initial coredump event\n");
        else if (events < 0)
            klog_perror("kstuff-ng: fpkg: [!] initial coredump event");
        else
            klog_printf("kstuff-ng: fpkg: [!] initial coredump event error: %ld\n",
                   (long)event.data);
        goto out;
    }
    if (ioctl(fd, IOCTL_ALTER_STATE, context) < 0) {
        klog_perror("kstuff-ng: fpkg: [!] ioctl ALTER_STATE");
        goto out;
    }
    uint32_t reported_state = context[4] & 0xffffU;
    uint32_t reported_phases = reported_state & ~0x10U;
    int reported_state_valid = reported_phases == 3U ||
                               reported_phases == 7U ||
                               reported_phases == 0xfU;

    /* One coherent pre-FINISH snapshot replaces the overlapping scalar
     * kernel_copyout calls used to locate state/flags. */
    if (kernel_copyout(g_mp4sc, mp4_snapshot, sizeof(mp4_snapshot)) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to snapshot the MP4 mailbox state\n");
        goto out;
    }

    uint64_t state_slot = 0;
    uint64_t flags_slot = 0;
    uint64_t buffer_slot = 0;
    for (uint32_t offset = 4; offset < 0x1000; offset += 4) {
        uint32_t flags = 0;
        memcpy(&flags, mp4_snapshot + offset, sizeof(flags));
        if ((flags & 0xffffU) != 0x212U)
            continue;

        /* Early kernels keep state immediately before flags; newer kernels
         * inserted one dword between them.  At this handshake boundary the
         * completed phase bits form a prefix (3, 7, or 15).  Prefer the
         * adjacent early layout so an accumulated coredump count at -8
         * cannot be mistaken for state on 1.x-2.x. */
        const uint32_t state_distances[2] = {4, 8};
        for (size_t layout = 0; layout < 2; layout++) {
            uint32_t distance = state_distances[layout];
            if (offset < distance)
                continue;
            uint32_t state = 0;
            memcpy(&state, mp4_snapshot + offset - distance,
                   sizeof(state));
            uint32_t phases = (state & 0xffffU) & ~0x10U;
            if ((reported_state_valid &&
                 (state & 0xffffU) != reported_state) ||
                (!reported_state_valid && phases != 3U &&
                 phases != 7U && phases != 0xfU))
                continue;
            state_slot = g_mp4sc + offset - distance;
            flags_slot = g_mp4sc + offset;
            break;
        }
        if (state_slot)
            break;
    }

    uint32_t finish[2] = {8, 0};
    if (ioctl(fd, IOCTL_FINISH, finish) < 0) {
        klog_perror("kstuff-ng: fpkg: [!] ioctl FINISH");
        goto out;
    }
    started = 0;

    if (!state_slot || !flags_slot) {
        klog_printf("kstuff-ng: fpkg: [!] coredump mailbox state/flags were not found\n");
        goto out;
    }
    /* FINISH publishes the buffer/IOMMU/size slots.  Preserve the original
     * ordering with a second coherent snapshot instead of reusing the
     * pre-FINISH state image. */
    if (kernel_copyout(g_mp4sc, mp4_snapshot, sizeof(mp4_snapshot)) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to snapshot the finalized MP4 mailbox state\n");
        goto out;
    }
    /* M.2-equipped systems add another 1-MiB-aligned kernel pointer at
     * softc+0x570.  A first-pointer scan therefore mistakes that mapping for
     * the coredump buffer.  Bind the buffer to the discovered mailbox record
     * before using the value scan as a fallback for unknown layouts. */
    uint64_t state_offset = state_slot - g_mp4sc;
    for (size_t i = 0;
         i < sizeof(g_mailbox_layouts) / sizeof(g_mailbox_layouts[0]);
         i++) {
        if (state_offset != g_mailbox_layouts[i].state)
            continue;
        uint64_t value = 0;
        memcpy(&value, mp4_snapshot + g_mailbox_layouts[i].buffer,
               sizeof(value));
        if ((value >> 40) == 0xffffffULL &&
            (value & 0xfffffULL) == 0) {
            buffer_slot = g_mp4sc + g_mailbox_layouts[i].buffer;
            break;
        }
    }
    if (!buffer_slot) {
        uint64_t first = (flags_slot - g_mp4sc) / 8;
        for (uint64_t index = first; index < 0x1000 / 8; index++) {
            uint64_t slot = g_mp4sc + index * 8;
            uint64_t value = 0;
            memcpy(&value, mp4_snapshot + index * 8, sizeof(value));
            if ((value >> 40) == 0xffffffULL &&
                (value & 0xfffffULL) == 0) {
                buffer_slot = slot;
                break;
            }
        }
    }
    if (!buffer_slot || buffer_slot < g_mp4sc + 16) {
        klog_printf("kstuff-ng: fpkg: [!] coredump mailbox buffer was not found\n");
        goto out;
    }

    uint64_t buffer = 0;
    if (kread64_checked(buffer_slot, &buffer) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to recheck the coredump buffer pointer\n");
        goto out;
    }
    if ((buffer >> 40) != 0xffffffULL || (buffer & 0xfffffULL) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] invalid coredump buffer pointer: 0x%lx\n",
               (unsigned long)buffer);
        goto out;
    }

    g_state_addr = state_slot;
    g_flags_addr = flags_slot;
    g_buffer_slot = buffer_slot;
    g_iommu_slot = buffer_slot - 8;
    g_size_slot = buffer_slot - 16;
    g_initialized = 1;
    result = 0;

out:
    if (started && fd >= 0) {
        uint32_t finish_failed[2] = {8, 0};
        (void)ioctl(fd, IOCTL_FINISH, finish_failed);
    }
    if (kq >= 0)
        close(kq);
    if (fd >= 0)
        close(fd);
    swap_auth(original_auth);
    return result;
}

static int open_transport_pair(int *fd_out, int *kq_out) {
    const char *path = "/dev/mp4/dump";
    *fd_out = -1;
    *kq_out = -1;

    if (revoke(path) < 0)
        klog_printf("kstuff-ng: fpkg: [!] revoke %s: %s (errno=%d)\n",
               path, strerror(errno), errno);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        klog_printf("kstuff-ng: fpkg: [!] open %s: %s (errno=%d)\n",
               path, strerror(errno), errno);
        return -1;
    }
    int kq = kqueue();
    if (kq < 0) {
        klog_perror("kstuff-ng: fpkg: [!] kqueue");
        close(fd);
        return -1;
    }
    struct kevent event;
    EV_SET(&event, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &event, 1, NULL, 0, NULL) < 0) {
        klog_perror("kstuff-ng: fpkg: [!] kevent register");
        close(kq);
        close(fd);
        return -1;
    }
    *fd_out = fd;
    *kq_out = kq;
    ++g_transport_opens;
    return 0;
}

void a53_transport_shutdown(void) {
    if (g_transport_kq < 0 && g_transport_fd < 0)
        return;
    uint64_t original_auth = swap_auth(SYSCORE_AUTH_ID);
    if (g_transport_kq >= 0) {
        close(g_transport_kq);
        g_transport_kq = -1;
    }
    if (g_transport_fd >= 0) {
        close(g_transport_fd);
        g_transport_fd = -1;
    }
    swap_auth(original_auth);
}

static int open_persistent_transport(void) {
    if (g_transport_fd >= 0 && g_transport_kq >= 0)
        return 0;
    if (open_transport_pair(&g_transport_fd, &g_transport_kq) != 0)
        return -1;
    if (!g_atexit_registered) {
        if (atexit(a53_transport_shutdown) != 0) {
            a53_transport_shutdown();
            return -1;
        }
        g_atexit_registered = 1;
    }
    return 0;
}

static int send_packet(struct deci5s_hdr *packet, uint32_t packet_length,
                       const void *data, uint32_t data_length,
                       struct sdbgp_packet_result *response) {
    uint64_t started = sceKernelReadTsc();
    uint64_t transaction = ++g_transactions;
    uint64_t original_auth = swap_auth(SYSCORE_AUTH_ID);
    const char *failure_stage = "validate request";
    int result = -1;
    int fd = -1;
    int kq = -1;
    int owns_pair = 0;
    int submitted = 0;
    int failure_reported = 0;
    uint64_t buffer = 0;
    uint64_t iommu = 0;
    uint64_t raw_buffer_size = 0;
    uint32_t request = 0;
    uint32_t command = 0;
    if (response)
        memset(response, 0, sizeof(*response));

    if (!packet || packet_length < data_length ||
        packet_length - data_length < sizeof(struct deci5s_cmd_hdr) ||
        (data_length && !data)) {
        klog_printf("kstuff-ng: fpkg: [!] invalid DECI5S transport request\n");
        goto out;
    }

    failure_stage = "open transport";
    if (g_persistent) {
        if (open_persistent_transport() != 0)
            goto out;
        fd = g_transport_fd;
        kq = g_transport_kq;
    } else {
        if (open_transport_pair(&fd, &kq) != 0)
            goto out;
        owns_pair = 1;
    }

    failure_stage = "prepare mailbox";
    if (kwrite32(g_state_addr, ~0x10U) != 0 ||
        kwrite32(g_flags_addr, 0x210U) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to prepare the coredump mailbox state\n");
        goto out;
    }
    /* Validate the complete aperture before copying any caller-controlled
     * packet bytes into it. */
    failure_stage = "validate mailbox aperture";
    if (kread64_checked(g_buffer_slot, &buffer) != 0 || !buffer ||
        (buffer >> 40) != 0xffffffULL || (buffer & 0xfffffULL) != 0 ||
        packet_length > UINT64_MAX - buffer ||
        kread64_checked(g_iommu_slot, &iommu) != 0 ||
        kread64_checked(g_size_slot, &raw_buffer_size) != 0 ||
        raw_buffer_size > UINT32_MAX || raw_buffer_size < packet_length) {
        klog_printf("kstuff-ng: fpkg: [!] invalid coredump mailbox buffer/IOMMU/size state\n");
        goto out;
    }

    failure_stage = "read request sequence";
    if (kread32_checked(g_mp4sc + 0x160, &request) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to read the coredump request sequence\n");
        goto out;
    }
    request++;
    command = coredump_command(request);

    /* Canonical A53 copies the outer SDBGP sequence_no into the response.
     * Bind every parser to the current kernel request generation so bytes
     * left after an earlier, longer response cannot satisfy readback. */
    packet->timestamp = sceKernelReadTsc();
    ((struct deci5s_cmd_hdr *)packet)->sequence_no = request;

    failure_stage = "copy request";
    if (kernel_copyin(packet, buffer, packet_length - data_length) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to copy the DECI5S packet into the mailbox\n");
        goto out;
    }
    failure_stage = "copy inline data";
    if (data_length &&
        kernel_copyin(data, buffer + packet_length - data_length,
                      data_length) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to copy DECI5S inline data into the mailbox\n");
        goto out;
    }
    uint32_t buffer_size = (uint32_t)raw_buffer_size;
    failure_stage = "program BAR2 aperture";
    if (kwrite32(g_zcn_bar2 + 0xf7000, (uint32_t)(iommu >> 32)) != 0 ||
        kwrite32(g_zcn_bar2 + 0xf8000, (uint32_t)iommu) != 0 ||
        kwrite32(g_zcn_bar2 + 0xf9000, buffer_size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to program the coredump mailbox aperture\n");
        goto out;
    }

    failure_stage = "publish request";
    if (kwrite32(g_mp4sc + 0x160, request) != 0 ||
        kwrite32(g_mp4sc + 0x164, command) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to publish the coredump mailbox request\n");
        goto out;
    }

    failure_stage = "trigger request";
    /* A failed MMIO copy can still have written the doorbell. From this
     * attempt onward, completion must be treated as uncertain on failure. */
    submitted = 1;
    if (kwrite32(g_zcn_bar2 + 0xf6000, command) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] failed to trigger the coredump mailbox request\n");
        goto out;
    }

    struct kevent event;
    struct timespec timeout = {15, 0};
    failure_stage = "wait for response";
    int events = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (events <= 0) {
        if (events == 0)
            klog_printf("kstuff-ng: fpkg: [!] DECI5S response timeout\n");
        else
            klog_perror("kstuff-ng: fpkg: [!] DECI5S response");
        result = -2;
    } else if ((event.flags & EV_ERROR) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] DECI5S kqueue event error: %ld\n", (long)event.data);
        result = -2;
    } else {
        result = 0;
    }

out:
    /* Every successfully opened dump descriptor gets exactly one FINISH,
     * including pre-trigger copy/MMIO failures.  Otherwise an optimization
     * failure could leave the mailbox session itself wedged. */
    if (result != 0) {
        report_transport_failure("SDBGP", transaction, failure_stage,
                                 result, submitted, request, command, 0x164U);
        failure_reported = 1;
    }
    if (fd >= 0) {
        uint32_t finish[2] = {8, 0};
        if (ioctl(fd, IOCTL_FINISH, finish) < 0) {
            klog_perror("kstuff-ng: fpkg: [!] ioctl FINISH");
            if (!submitted)
                fpkg_notify_critical(
                    "[!] CRITICAL FPKG install error: SDBGP transaction #%lu "
                    "could not finish; mailbox cleanup is unconfirmed",
                    (unsigned long)transaction);
            if (result == 0) {
                failure_stage = "ioctl FINISH";
                result = -3;
            }
        }
    }
    if (result != 0 && !failure_reported)
        report_transport_failure("SDBGP", transaction, failure_stage,
                                 result, submitted, request, command, 0x164U);
    if (owns_pair) {
        if (kq >= 0)
            close(kq);
        if (fd >= 0)
            close(fd);
    } else if (result != 0 && g_persistent) {
        a53_transport_shutdown();
    }
    swap_auth(original_auth);
    g_elapsed_ticks += sceKernelReadTsc() - started;
    if (result == 0 && response) {
        response->buffer = buffer;
        response->buffer_size = (uint32_t)raw_buffer_size;
        response->sequence_no = request;
        /* The MP4 dump transport appends the response directly after the
         * complete request packet.  Keeping this boundary avoids treating
         * an older response left elsewhere in the aperture as current. */
        response->response_offset = packet_length;
    }
    return result;
}

static void initialize_outer(struct deci5s_cmd_hdr *header,
                             uint32_t total_size, uint32_t count) {
    memset(header, 0, sizeof(*header));
    header->header.magic = DECI5S_MAGIC;
    header->header.self_size = sizeof(struct deci5s_hdr);
    header->header.packet_size = total_size;
    header->header.src = DECI5S_SRC_KERNEL;
    header->header.dst = DECI5S_DST_MP4;
    header->header.protocol_id = DECI5S_PROTO_SDBGP;
    header->dcmp = DECI5S_DCMP;
    /* SceDeci5sSdbgpHeader::total_size starts at the SDBGP header, not at
     * the outer DECI5S header.  The legacy 0x50 constant is correct only for
     * the 0x78-byte scalar READ_MEMORY request; GET_CONF is 0x60 bytes and
     * therefore requires 0x38 here. */
    header->code = total_size - sizeof(struct deci5s_hdr);
    header->num_commands = count;
}

/* Failure-only diagnostics for scalar READ_MEMORY. Inspect copied bytes with
 * independent bounds checks, even when the packet's own lengths are invalid.
 * This never changes which response the parser accepts or dumps payload data. */
static void report_read_response_failure(const uint8_t *raw, size_t raw_size,
                                         const struct sdbgp_packet_result *response,
                                         uint64_t address, uint32_t size) {
    const size_t offset = response->response_offset;
    klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY expected: addr=0x%lx size=0x%x sequence=0x%x "
           "response_off=0x%lx buffer_size=0x%x copied=0x%lx\n",
           (unsigned long)address, size, response->sequence_no,
           (unsigned long)offset, response->buffer_size, (unsigned long)raw_size);
    if (offset > raw_size || sizeof(struct deci5s_cmd_hdr) > raw_size - offset) {
        klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY truncated outer header at expected response offset\n");
        return;
    }
    struct deci5s_cmd_hdr outer;
    memcpy(&outer, raw + offset, sizeof(outer));
    klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY outer: magic=0x%x self=0x%x packet_size=0x%x "
           "src=0x%x dst=0x%x protocol=0x%x\n",
           outer.header.magic, outer.header.self_size, outer.header.packet_size,
           outer.header.src, outer.header.dst, outer.header.protocol_id);
    klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY SDBGP: dcmp=0x%x code=0x%x sequence=0x%x "
           "packet_no=%u attr=0x%x commands=%u outer_attr=0x%x\n",
           outer.dcmp, outer.code, outer.sequence_no, outer.packet_no,
           outer.attr, outer.num_commands, outer.header.attr);
    if (outer.header.packet_size < sizeof(outer) ||
        outer.header.packet_size > raw_size - offset)
        klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY outer packet_size is outside copied response bounds\n");

    const size_t command_offset = offset + sizeof(outer);
    if (sizeof(struct sdbgp_command) > raw_size - command_offset) {
        klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY truncated command header\n");
        return;
    }
    struct sdbgp_command command;
    memcpy(&command, raw + command_offset, sizeof(command));
    klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY command: self=0x%x total=0x%x type=0x%x "
           "flags=0x%x command_no=%u packet_no=%u\n",
           command.self_size, command.total_size, command.type,
           command.flags, command.command_no, command.packet_no);
    if (command.self_size < sizeof(command) ||
        command.total_size < command.self_size ||
        command.total_size > raw_size - command_offset ||
        (uint64_t)sizeof(outer) + command.total_size != outer.header.packet_size)
        klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY command lengths do not match outer packet bounds\n");
    if (command.self_size < sizeof(command) ||
        command.self_size > raw_size - command_offset ||
        sizeof(struct sdbgp_read_result) >
            raw_size - command_offset - command.self_size) {
        klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY result header is unavailable at command.self_size\n");
        return;
    }
    struct sdbgp_read_result result;
    memcpy(&result, raw + command_offset + command.self_size, sizeof(result));
    klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY result: self=0x%x access_and_type=0x%x addr=0x%lx "
           "requested=0x%lx transferred=0x%lx status=0x%x\n",
           result.self_size, result.access_and_type, (unsigned long)result.addr,
           (unsigned long)result.requested, (unsigned long)result.transferred,
           result.status);
    if ((uint64_t)command.self_size + sizeof(result) + size > command.total_size)
        klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY command is too short for the result and requested data\n");
}

static int read_memory(uint64_t address, void *destination, uint32_t size) {
    struct {
        struct deci5s_cmd_hdr header;
        struct { uint32_t self, total, type, pad[4], args; } command;
        struct deci5s_mem_arg argument;
    } packet;
    if (!g_initialized || !destination || size == 0 || size > INT_MAX)
        return -1;

    memset(&packet, 0, sizeof(packet));
    initialize_outer(&packet.header, sizeof(packet), 1);
    packet.command.self = sizeof(packet.command);
    packet.command.total = sizeof(packet.command) + sizeof(packet.argument);
    packet.command.type = SDBGP_READ_MEMORY;
    packet.command.args = 1;
    packet.argument.self_size = sizeof(packet.argument);
    packet.argument.access_size = access_size(address, size);
    packet.argument.mem_type = MEM_TYPE_PA_TO_EL3;
    packet.argument.addr = address;
    packet.argument.size = size;

    struct sdbgp_packet_result response;
    if (send_packet(&packet.header.header, sizeof(packet), NULL, 0,
                    &response) != 0)
        return -1;

    size_t scan_size = response.buffer_size;
    if (scan_size > SDBGP_BATCH_SCAN_CAP)
        scan_size = SDBGP_BATCH_SCAN_CAP;
    uint8_t *raw = calloc(1, scan_size);
    if (!raw) {
        klog_printf("kstuff-ng: fpkg: [!] A53 read 0x%lx response allocation failed (size=0x%lx)\n",
               (unsigned long)address, (unsigned long)scan_size);
        return -1;
    }
    int copied = kernel_copyout(response.buffer, raw, scan_size);
    int parsed = copied == 0 &&
        parse_read_response(raw, scan_size, response.response_offset,
                            response.sequence_no, 1, 0,
                            address, size, destination) == 0;
    if (!parsed) {
        klog_printf("kstuff-ng: fpkg: [!] A53 read 0x%lx response validation failed\n",
               (unsigned long)address);
        if (copied != 0)
            klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY kernel_copyout failed: result=%d buffer=0x%lx "
                   "size=0x%lx response_off=0x%x sequence=0x%x\n",
                   copied, (unsigned long)response.buffer, (unsigned long)scan_size,
                   response.response_offset, response.sequence_no);
        else
            report_read_response_failure(raw, scan_size, &response, address, size);
        free(raw);
        return -1;
    }
    free(raw);
    return (int)size;
}

static int write_memory(uint64_t address, const void *source, uint32_t size) {
    /* Scalar writes share the authenticated stock completion path. Grouped
     * writes retain their persistent transport and validate every write ACK. */
    int result = a53_transport_write_memory_on_core(A53_CORE_LANE0, address,
                                                    source, size);
    if (result != 0)
        g_lane0_publication_uncertain = 1;
    return result;
}

static int locate_sdbgp_response(const uint8_t *raw, size_t raw_size,
                                 size_t response_offset,
                                 uint32_t sequence_no,
                                 uint32_t response_command_count,
                                 struct sdbgp_response_view *view) {
    if (!raw || !view || response_command_count == 0 ||
        response_command_count > SDBGP_BATCH_READ_MAX ||
        response_offset > raw_size ||
        sizeof(struct deci5s_cmd_hdr) > raw_size - response_offset)
        return -1;

    /* /dev/mp4/dump retains the request at the start of the aperture and
     * appends its response at the request-size boundary.  Validate that one
     * current boundary instead of scanning stale tail bytes for lookalikes. */
    struct deci5s_cmd_hdr outer;
    memcpy(&outer, raw + response_offset, sizeof(outer));
    uint32_t command_count = outer.num_commands;

    if (outer.header.magic != DECI5S_MAGIC ||
        outer.header.self_size != sizeof(struct deci5s_hdr) ||
        outer.header.src != DECI5S_DST_MP4 ||
        outer.header.dst != DECI5S_SRC_KERNEL ||
        outer.header.protocol_id != DECI5S_PROTO_SDBGP ||
        outer.header.packet_size < sizeof(struct deci5s_cmd_hdr) ||
        outer.header.packet_size > raw_size - response_offset ||
        outer.dcmp != DECI5S_DCMP ||
        outer.code != outer.header.packet_size - sizeof(struct deci5s_hdr) ||
        outer.sequence_no != sequence_no || outer.packet_no != 0 ||
        outer.attr != 1 || command_count != response_command_count)
        return -1;

    size_t packet_end = response_offset + outer.header.packet_size;
    size_t command_offset = response_offset + sizeof(outer);
    uint32_t seen_commands = 0;
    for (uint32_t i = 0; i < command_count; i++) {
        struct sdbgp_command command;
        if (command_offset + sizeof(command) > packet_end)
            return -1;
        memcpy(&command, raw + command_offset, sizeof(command));
        if (command.self_size < sizeof(command) ||
            command.total_size < command.self_size ||
            command.total_size > packet_end - command_offset ||
            command.command_no >= command_count ||
            (seen_commands & (1U << command.command_no)) != 0)
            return -1;
        seen_commands |= 1U << command.command_no;
        command_offset += command.total_size;
    }
    if (command_offset != packet_end ||
        seen_commands != ((1U << command_count) - 1U))
        return -1;

    view->packet_offset = response_offset;
    view->commands_offset = response_offset + sizeof(outer);
    view->packet_end = packet_end;
    view->command_count = command_count;
    return 0;
}

static int find_response_command(const uint8_t *raw,
                                 const struct sdbgp_response_view *view,
                                 uint32_t command_number,
                                 uint32_t expected_type,
                                 size_t *command_offset_out,
                                 struct sdbgp_command *command_out) {
    if (!raw || !view || !command_offset_out || !command_out ||
        command_number >= view->command_count)
        return -1;

    size_t command_offset = view->commands_offset;
    for (uint32_t i = 0; i < view->command_count; i++) {
        struct sdbgp_command command;
        memcpy(&command, raw + command_offset, sizeof(command));
        if (command.command_no == command_number) {
            if (command.type != expected_type)
                return -1;
            *command_offset_out = command_offset;
            *command_out = command;
            return 0;
        }
        command_offset += command.total_size;
    }
    return -1;
}

static int parse_read_response(const uint8_t *raw, size_t raw_size,
                               size_t response_offset,
                               uint32_t sequence_no,
                               uint32_t response_command_count,
                               uint32_t command_number,
                               uint64_t expected_address,
                               uint32_t expected_size, void *destination) {
    struct sdbgp_response_view view;
    struct sdbgp_command command;
    size_t command_offset = 0;
    if (!destination || expected_size == 0 ||
        locate_sdbgp_response(raw, raw_size, response_offset, sequence_no,
                              response_command_count, &view) != 0 ||
        find_response_command(raw, &view, command_number,
                              SDBGP_RES_READ_MEMORY, &command_offset,
                              &command) != 0)
        return -1;

    size_t result_offset = command_offset + command.self_size;
    struct sdbgp_read_result result;
    if (result_offset + sizeof(result) >
        command_offset + command.total_size)
        return -1;
    memcpy(&result, raw + result_offset, sizeof(result));
    if (result.self_size != sizeof(result) || result.status != 0 ||
        result.access_and_type != (access_size(expected_address, expected_size) |
                                   (MEM_TYPE_PA_TO_EL3 << 8)) ||
        result.addr != expected_address || result.requested != expected_size ||
        result.transferred != expected_size)
        return -1;

    size_t data_offset = result_offset + sizeof(result);
    if (expected_size > command_offset + command.total_size - data_offset)
        return -1;
    memcpy(destination, raw + data_offset, expected_size);
    return 0;
}

static int parse_write_response(const uint8_t *raw, size_t raw_size,
                                size_t response_offset,
                                uint32_t sequence_no,
                                uint32_t command_count,
                                uint32_t command_number,
                                const struct deci5s_mem_arg *argument) {
    struct sdbgp_response_view view;
    struct sdbgp_command command;
    size_t command_offset = 0;
    if (!argument ||
        locate_sdbgp_response(raw, raw_size, response_offset, sequence_no,
                              command_count, &view) != 0 ||
        find_response_command(raw, &view, command_number, SDBGP_RES_WRITE_MEMORY,
                              &command_offset, &command) != 0 ||
        command.self_size != sizeof(struct sdbgp_write_command) ||
        command.flags != 0 || command.packet_no != 0 ||
        command.total_size < command.self_size +
                             sizeof(struct sdbgp_read_result))
        return -1;

    struct sdbgp_write_command response;
    struct sdbgp_read_result result;
    memcpy(&response, raw + command_offset, sizeof(response));
    memcpy(&result, raw + command_offset + command.self_size, sizeof(result));
    /* Stock WRITE_MEMORY uses the same per-argument result ABI as READ_MEMORY.
     * A matching word in RAM cannot substitute for this completion response. */
    uint32_t access_and_type = argument->access_size |
                              ((uint32_t)argument->mem_type << 8);
    return response.n_args == 1 && result.self_size == sizeof(result) &&
           result.access_and_type == access_and_type && result.status == 0 &&
           result.addr == argument->addr && result.requested == argument->size &&
           result.transferred == argument->size ? 0 : -1;
}

static int read_many(void *context, const uint64_t *addresses,
                     const uint32_t *sizes, void *const *destinations,
                     uint32_t count) {
    (void)context;
    struct read_block {
        struct sdbgp_read_command command;
        struct deci5s_mem_arg argument;
    };
    if (!g_batch || !addresses || !sizes || !destinations || count == 0 ||
        count > SDBGP_BATCH_READ_MAX)
        return -1;
    for (uint32_t i = 0; i < count; i++) {
        if (!destinations[i] || sizes[i] == 0 || sizes[i] > 0x100U)
            return -1;
    }

    size_t packet_size = sizeof(struct deci5s_cmd_hdr) +
                         count * sizeof(struct read_block);
    uint64_t raw_mailbox_size = 0;
    if (kread64_checked(g_size_slot, &raw_mailbox_size) != 0 ||
        raw_mailbox_size > UINT32_MAX || packet_size > raw_mailbox_size)
        return -1;
    uint32_t mailbox_size = (uint32_t)raw_mailbox_size;
    size_t scan_size = mailbox_size;
    if (scan_size > SDBGP_BATCH_SCAN_CAP)
        scan_size = SDBGP_BATCH_SCAN_CAP;
    uint8_t *packet = calloc(1, packet_size);
    if (!packet)
        return -1;
    uint8_t *raw = calloc(1, scan_size);
    if (!raw) {
        free(packet);
        return -1;
    }
    struct deci5s_cmd_hdr *header = (struct deci5s_cmd_hdr *)packet;
    initialize_outer(header, (uint32_t)packet_size, count);
    struct read_block *blocks = (struct read_block *)(header + 1);
    for (uint32_t i = 0; i < count; i++) {
        blocks[i].command.common.self_size = sizeof(blocks[i].command);
        blocks[i].command.common.total_size = sizeof(blocks[i]);
        blocks[i].command.common.type = SDBGP_READ_MEMORY;
        blocks[i].command.common.command_no = i;
        blocks[i].command.n_args = 1;
        blocks[i].argument.self_size = sizeof(blocks[i].argument);
        blocks[i].argument.access_size = access_size(addresses[i], sizes[i]);
        blocks[i].argument.mem_type = MEM_TYPE_PA_TO_EL3;
        blocks[i].argument.addr = addresses[i];
        blocks[i].argument.size = sizes[i];
    }
    struct sdbgp_packet_result response;
    int result = send_packet(&header->header, (uint32_t)packet_size, NULL, 0,
                             &response);
    free(packet);
    if (result != 0) {
        free(raw);
        return -1;
    }
    if (scan_size > response.buffer_size)
        scan_size = response.buffer_size;
    if (kernel_copyout(response.buffer, raw, scan_size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] A53 batch read response copyout failed\n");
        free(raw);
        return -1;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (parse_read_response(raw, scan_size, response.response_offset,
                                response.sequence_no, count, i, addresses[i],
                                sizes[i], destinations[i]) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] A53 batch read response validation failed: "
                   "item=%u/%u address=0x%lx size=0x%x request=%u\n",
                   i + 1U, count, (unsigned long)addresses[i], sizes[i],
                   response.sequence_no);
            free(raw);
            return -1;
        }
    }
    free(raw);
    return 0;
}

static int write_many_read_many(
        void *context, const uint64_t *addresses, const void *const *sources,
        const uint32_t *sizes, void *const *destinations, uint32_t count) {
    (void)context;
    struct read_block {
        struct sdbgp_read_command command;
        struct deci5s_mem_arg argument;
    };
    uint32_t write_sizes[SDBGP_MIXED_WRITE_MAX];

    if (!g_mixed_io || !addresses || !sources || !sizes || !destinations ||
        count == 0 || count > SDBGP_MIXED_WRITE_MAX)
        return -1;
    uint32_t packet_size = sizeof(struct deci5s_cmd_hdr) +
                           count * sizeof(struct read_block);
    for (uint32_t i = 0; i < count; i++) {
        if (!sources[i] || !destinations[i] || sizes[i] == 0 ||
            sizes[i] > SDBGP_MAX_WRITE_CHUNK ||
            sizes[i] > SDBGP_MIXED_ITEM_MAX)
            return -1;
        write_sizes[i] = sizeof(struct sdbgp_write_command) +
                         sizeof(struct deci5s_mem_arg) + round_up_8(sizes[i]);
        if (write_sizes[i] > UINT32_MAX - packet_size)
            return -1;
        packet_size += write_sizes[i];
    }
    uint64_t raw_mailbox_size = 0;
    if (kread64_checked(g_size_slot, &raw_mailbox_size) != 0 ||
        raw_mailbox_size > UINT32_MAX || packet_size > raw_mailbox_size)
        return -1;
    uint32_t mailbox_size = (uint32_t)raw_mailbox_size;
    size_t scan_size = mailbox_size;
    if (scan_size > SDBGP_BATCH_SCAN_CAP)
        scan_size = SDBGP_BATCH_SCAN_CAP;
    uint8_t *packet = calloc(1, packet_size);
    if (!packet)
        return -1;
    /* Allocate every fallible host buffer before the packet can mutate A53
     * memory.  After send_packet succeeds, only copyout/validation remains. */
    uint8_t *raw = calloc(1, scan_size);
    if (!raw) {
        free(packet);
        return -1;
    }
    struct deci5s_cmd_hdr *header = (struct deci5s_cmd_hdr *)packet;
    initialize_outer(header, packet_size, count * 2U);

    uint32_t offset = sizeof(*header);
    for (uint32_t i = 0; i < count; i++) {
        struct sdbgp_write_command *command =
            (struct sdbgp_write_command *)(packet + offset);
        struct deci5s_mem_arg *argument =
            (struct deci5s_mem_arg *)(packet + offset + sizeof(*command));
        command->common.self_size = sizeof(*command);
        command->common.total_size = write_sizes[i];
        command->common.type = SDBGP_WRITE_MEMORY;
        command->common.command_no = i;
        command->n_args = 1;
        argument->self_size = sizeof(*argument);
        argument->access_size = access_size(addresses[i], sizes[i]);
        argument->mem_type = MEM_TYPE_PA_TO_EL3;
        argument->addr = addresses[i];
        argument->size = sizes[i];
        memcpy(argument + 1, sources[i], sizes[i]);
        offset += write_sizes[i];
    }
    for (uint32_t i = 0; i < count; i++) {
        struct read_block *block = (struct read_block *)(packet + offset);
        block->command.common.self_size = sizeof(block->command);
        block->command.common.total_size = sizeof(*block);
        block->command.common.type = SDBGP_READ_MEMORY;
        block->command.common.command_no = i + count;
        block->command.n_args = 1;
        block->argument.self_size = sizeof(block->argument);
        block->argument.access_size = access_size(addresses[i], sizes[i]);
        block->argument.mem_type = MEM_TYPE_PA_TO_EL3;
        block->argument.addr = addresses[i];
        block->argument.size = sizes[i];
        offset += sizeof(*block);
    }

    struct sdbgp_packet_result response;
    int prior_uncertainty = g_lane0_publication_uncertain;
    g_lane0_publication_uncertain = 1;
    int result = send_packet(&header->header, packet_size, NULL, 0, &response);
    free(packet);
    if (result != 0) {
        free(raw);
        return -1;
    }
    if (scan_size > response.buffer_size)
        scan_size = response.buffer_size;
    if (kernel_copyout(response.buffer, raw, scan_size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] A53 grouped write/readback response copyout failed\n");
        free(raw);
        return -1;
    }
    for (uint32_t i = 0; i < count; i++) {
        const struct deci5s_mem_arg argument = {
            .access_size = access_size(addresses[i], sizes[i]),
            .mem_type = MEM_TYPE_PA_TO_EL3,
            .addr = addresses[i],
            .size = sizes[i],
        };
        if (parse_write_response(raw, scan_size, response.response_offset,
                                 response.sequence_no, count * 2U, i,
                                 &argument) != 0 ||
            parse_read_response(raw, scan_size, response.response_offset,
                                response.sequence_no, count * 2U, i + count,
                                addresses[i], sizes[i], destinations[i]) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] A53 grouped write/readback validation failed: "
                   "item=%u/%u address=0x%lx size=0x%x request=%u\n",
                   i + 1U, count, (unsigned long)addresses[i], sizes[i],
                   response.sequence_no);
            free(raw);
            return -1;
        }
    }
    free(raw);
    g_lane0_publication_uncertain = prior_uncertainty;
    return 0;
}

static int write_pair_read_pair(
        void *context, uint64_t address0, const void *source0, uint32_t size0,
        void *readback0, uint64_t address1, const void *source1,
        uint32_t size1, void *readback1) {
    const uint64_t addresses[2] = {address0, address1};
    const void *sources[2] = {source0, source1};
    const uint32_t sizes[2] = {size0, size1};
    void *destinations[2] = {readback0, readback1};
    return write_many_read_many(context, addresses, sources, sizes,
                                destinations, 2);
}

static int callback_read(void *context, uint64_t address, void *destination,
                         uint32_t size) {
    (void)context;
    return read_memory(address, destination, size);
}

static int callback_write(void *context, uint64_t address, const void *source,
                          uint32_t size) {
    (void)context;
    return write_memory(address, source, size);
}

static void callback_log(void *context, const char *message) {
    (void)context;
    klog_printf("kstuff-ng: fpkg: %s\n", message);
}

static void callback_critical(void *context, const char *message) {
    (void)context;
    fpkg_notify_critical("%s", message);
}

static uint64_t callback_transactions(void *context) {
    (void)context;
    return g_transactions;
}

static uint64_t callback_opens(void *context) {
    (void)context;
    return g_transport_opens;
}

static uint64_t callback_ticks(void *context) {
    (void)context;
    return g_elapsed_ticks;
}

static int callback_publish_code(void *context,
                                 enum fpkg_publish_phase phase,
                                 uint64_t address, uint32_t expected) {
    (void)context;
    /* The preceding phase has already written and verified every word through
     * lane0's stock WRITE_MEMORY, including its local cache maintenance.
     * Rewriting one verified word on lane1 publishes the phase on that core. */
    /* The patcher can reconcile a failed lane0 write through RAM readback.
     * That proves bytes, not completion of its cache-maintenance epilogue. */
    if (g_lane0_publication_uncertain &&
        a53_transport_write_memory_on_core(A53_CORE_LANE0, address,
                                           &expected, sizeof(expected)) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] publish phase %u reconciled lane0 cache-sync failed\n",
               (unsigned)phase);
        return -1;
    }
    if (a53_transport_write_memory_on_core(A53_CORE_LANE1, address,
                                           &expected, sizeof(expected)) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] publish phase %u lane1 cache-sync failed\n",
               (unsigned)phase);
        return -1;
    }
    uint32_t current = 0;
    if (read_memory(address, &current, sizeof(current)) !=
            (int)sizeof(current) || current != expected) {
        klog_printf("kstuff-ng: fpkg: [!] publish phase %u post-sync readback mismatch @ PA 0x%lx\n",
               (unsigned)phase, (unsigned long)address);
        return -1;
    }
    g_lane0_publication_uncertain = 0;
    return 0;
}

int a53_transport_initialize(const struct a53_transport_options *options) {
    if (!options)
        return -1;
    a53_transport_shutdown();
    g_initialized = 0;
    g_transactions = 0;
    g_transport_opens = 0;
    g_elapsed_ticks = 0;
    g_lane0_publication_uncertain = 0;
    g_persistent = options->persistent;
    g_batch = options->batch;
    g_mixed_io = options->mixed_io;
    g_target = options->target;
    g_mp4sc = 0;
    if (find_mp4_device() != 0)
        return -1;
    return initialize_mailbox();
}

int a53_transport_get_version(char *out, uint32_t out_size) {
    struct {
        struct deci5s_cmd_hdr header;
        struct { uint32_t self, total, type, pad[4], args; } command;
    } packet;
    if (!out || out_size < 2)
        return -1;
    memset(&packet, 0, sizeof(packet));
    initialize_outer(&packet.header, sizeof(packet), 1);
    packet.command.self = sizeof(packet.command);
    packet.command.total = sizeof(packet.command);
    packet.command.type = SDBGP_GET_CONF;
    struct sdbgp_packet_result response;
    if (send_packet(&packet.header.header, sizeof(packet), NULL, 0,
                    &response) != 0)
        return -1;

    memset(out, 0, out_size);
    size_t scan_size = response.buffer_size;
    if (scan_size > SDBGP_BATCH_SCAN_CAP)
        scan_size = SDBGP_BATCH_SCAN_CAP;
    uint8_t *raw = calloc(1, scan_size);
    if (!raw || kernel_copyout(response.buffer, raw, scan_size) != 0) {
        free(raw);
        klog_printf("kstuff-ng: fpkg: [!] GET_CONF response copyout failed\n");
        return -1;
    }

    struct sdbgp_response_view view;
    struct sdbgp_command command;
    size_t command_offset = 0;
    if (locate_sdbgp_response(raw, scan_size, response.response_offset,
                              response.sequence_no, 1, &view) != 0 ||
        find_response_command(raw, &view, 0, SDBGP_RES_GET_CONF,
                              &command_offset, &command) != 0) {
        free(raw);
        klog_printf("kstuff-ng: fpkg: [!] GET_CONF response envelope validation failed\n");
        return -1;
    }

    const char release_marker[] = "releases/";
    size_t text_begin = command_offset + command.self_size;
    size_t text_end = command_offset + command.total_size;
    size_t marker = text_begin;
    while (marker + sizeof(release_marker) - 1U <= text_end &&
           memcmp(raw + marker, release_marker,
                  sizeof(release_marker) - 1U) != 0)
        marker++;
    if (marker + sizeof(release_marker) - 1U > text_end) {
        free(raw);
        klog_printf("kstuff-ng: fpkg: [!] GET_CONF release string was not found in the current response\n");
        return -1;
    }

    size_t string_begin = marker;
    while (string_begin > text_begin && raw[string_begin - 1U] >= 0x20U &&
           raw[string_begin - 1U] <= 0x7eU)
        string_begin--;
    size_t string_end = marker + sizeof(release_marker) - 1U;
    while (string_end < text_end && raw[string_end] >= 0x20U &&
           raw[string_end] <= 0x7eU)
        string_end++;
    size_t string_size = string_end - string_begin;
    if (string_size >= out_size)
        string_size = out_size - 1U;
    memcpy(out, raw + string_begin, string_size);
    free(raw);
    return 0;
}

uint32_t a53_transport_parse_release(const char *version) {
    const char *release = strstr(version, "releases/");
    unsigned int major = 0;
    unsigned int minor = 0;
    if (!release || sscanf(release + 9, "%u.%u", &major, &minor) != 2 ||
        major > 99 || minor > 99)
        return 0;
    return ((major / 10) << 28) | ((major % 10) << 24) |
           ((minor / 10) << 20) | ((minor % 10) << 16);
}

void a53_transport_reset_stats(void) {
    g_transactions = 0;
    g_transport_opens = 0;
    g_elapsed_ticks = 0;
}

void a53_transport_make_fpkg(struct fpkg_patch_transport *out, int fast_mode,
                            uint32_t firmware) {
    memset(out, 0, sizeof(*out));
    out->read = callback_read;
    out->write = callback_write;
    out->read_many = g_batch ? read_many : NULL;
    /* Start with the pair adapter. The FPKG frontend explicitly enables the
     * wider grouped helper and its write limit after selecting its policy. */
    out->write_many_read_many = NULL;
    out->write_pair_read_pair = g_mixed_io ? write_pair_read_pair : NULL;
    /* Every pinned stock A53 image from 1.00 through 11.40 has exactly two
     * IC IALLU operations in WRITE_MEMORY. Runtime publication additionally
     * requires one of the known kernel mailbox layouts. MSGBUF firmwares use
     * their dedicated one-shot cache-maintenance path instead. */
    int stock_write_firmware = firmware >= 0x01000000U &&
                               firmware <= 0x11400000U;
    int reviewed_lanes = direct_lane_layout_supported();
    out->publish_code = stock_write_firmware && reviewed_lanes
        ? callback_publish_code : NULL;
    if (stock_write_firmware && !out->publish_code)
        klog_printf("kstuff-ng: fpkg: [!] cross-core publish disabled: unreviewed mailbox layout\n");
    out->log = callback_log;
    out->critical = callback_critical;
    out->transaction_count = callback_transactions;
    out->transport_open_count = callback_opens;
    out->elapsed_ticks = callback_ticks;
    out->fast_mode = fast_mode;
    out->batch_enabled = g_batch;
    out->mixed_io_enabled = g_mixed_io;
}

int a53_transport_enable_grouped_fpkg(struct fpkg_patch_transport *out,
                                     uint32_t write_limit) {
    if (!out || !out->fast_mode || !g_batch || !g_mixed_io ||
        write_limit < 2U || write_limit > SDBGP_MIXED_WRITE_MAX)
        return -1;
    out->write_many_read_many = write_many_read_many;
    out->grouped_write_limit = write_limit;
    return 0;
}

/* GET_MSGBUF still uses the MP4 transport's DMA aperture for code upload. */
#define A53_DMA_SOURCE_OFF 0x4000U
#define A53_DMA_AUX_SOURCE_OFF 0x5000U
#define SDBGP_SCAN_SIZE 0x1000U

_Static_assert(MSGBUF_DMA_SOURCE_PA ==
                   A53_DMA_BASE_PA + A53_DMA_SOURCE_OFF,
               "A53 DMA source offset");

static int msgbuf_firmware_supported(uint32_t firmware) {
    return (firmware >= 0x11600000U && firmware <= 0x13600000U) ||
           firmware == 0x14000000U || firmware == 0x14100000U;
}

static int direct_lane_layout_supported(void) {
    if (!g_initialized)
        return 0;
    uint64_t state = g_state_addr - g_mp4sc;
    uint64_t flags = g_flags_addr - g_mp4sc;
    uint64_t size = g_size_slot - g_mp4sc;
    uint64_t iommu = g_iommu_slot - g_mp4sc;
    uint64_t buffer = g_buffer_slot - g_mp4sc;
    for (size_t i = 0;
         i < sizeof(g_mailbox_layouts) / sizeof(g_mailbox_layouts[0]); i++) {
        if (state == g_mailbox_layouts[i].state &&
            flags == g_mailbox_layouts[i].flags &&
            size == g_mailbox_layouts[i].size &&
            iommu == g_mailbox_layouts[i].iommu &&
            buffer == g_mailbox_layouts[i].buffer)
            return 1;
    }
    return 0;
}

static int send_sdbgp_packet_ex(void *request, uint32_t request_size,
                                 const void *source, uint32_t source_size,
                                 int core1, int far_write, uint64_t *buffer_out,
                                 const struct deci5s_mem_arg *write_arguments,
                                 uint32_t write_count, int worker_invoke,
                                 uint32_t source_offset_override,
                                 int allow_response_timeout,
                                 int clear_response, int quiet_probe) {
    uint64_t started = sceKernelReadTsc();
    uint64_t transaction = ++g_transactions;
    uint64_t original_auth = swap_auth(SYSCORE_AUTH_ID);
    const char *failure_stage = "validate request";
    uint64_t buffer = 0, iommu = 0, raw_size = 0;
    uint32_t sequence = 0;
    uint32_t command = 0;
    uint32_t shadow = core1 ? 0x168U : 0x164U;
    int result = -1;
    int fd = -1, kq = -1;
    int submitted = 0;
    int failure_reported = 0;
    uint8_t *response_data = NULL;
    uint32_t response_size = 0;
    if (buffer_out)
        *buffer_out = 0;
    if (!direct_lane_layout_supported() ||
        !request || request_size < sizeof(struct deci5s_cmd_hdr) +
                                    (core1 ? 0x40U : 0U) ||
        (source_size && !source) ||
        (source_offset_override ?
            (source_offset_override != 0x10000U ||
             source_size != MSGBUF_NEW_TABLE_PUBLISH_SIZE ||
             !far_write) :
            source_size > SDBGP_SCAN_SIZE) ||
        (worker_invoke && (write_count || !core1 || far_write)) ||
        (allow_response_timeout &&
         (far_write || !buffer_out || source_size ||
          write_count || worker_invoke)) ||
        (clear_response &&
         (far_write || !buffer_out || source_size ||
          write_count || worker_invoke)) ||
        (quiet_probe &&
         (far_write || !buffer_out || source_size ||
          write_count || worker_invoke)) ||
        (write_count && (!write_arguments || write_count > 2 || far_write ||
                         source_size))) {
        klog_printf("kstuff-ng: fpkg: [!] invalid SDBGP transport request or mailbox layout\n");
        goto out;
    }
    if (write_count) {
        /* The stock builder reserves a result plus padded argument bytes.
         * Allocate before submission; inspect the snapshot before FINISH. */
        failure_stage = "allocate WRITE_MEMORY response";
        response_size = sizeof(struct deci5s_cmd_hdr);
        for (uint32_t i = 0; i < write_count; i++) {
            if (write_arguments[i].size == 0 ||
                write_arguments[i].size > SDBGP_MAX_WRITE_CHUNK)
                goto out;
            response_size += sizeof(struct sdbgp_write_command) +
                             sizeof(struct sdbgp_read_result) +
                             round_up_8((uint32_t)write_arguments[i].size);
        }
    }
    if (response_size) {
        response_data = malloc(response_size);
        if (!response_data)
            goto out;
    }
    /* Scalar/batch preflight may have retained the dump fd. Direct lane
     * transactions need their own coredump session. */
    a53_transport_shutdown();
    failure_stage = "open transport";
    if (open_transport_pair(&fd, &kq) != 0)
        goto out;
    failure_stage = "prepare and validate mailbox";
    if (kwrite32(g_state_addr, ~0x10U) != 0 ||
        kwrite32(g_flags_addr, 0x210U) != 0 ||
        kread64_checked(g_buffer_slot, &buffer) != 0 ||
        kread64_checked(g_iommu_slot, &iommu) != 0 ||
        kread64_checked(g_size_slot, &raw_size) != 0 ||
        kread32_checked(g_mp4sc + 0x160, &sequence) != 0 ||
        (buffer >> 40) != 0xffffffULL ||
        (buffer & 0xfffffULL) != 0 ||
        raw_size > UINT32_MAX ||
        raw_size > UINT64_MAX - buffer ||
        raw_size < A53_DMA_SOURCE_OFF + SDBGP_SCAN_SIZE ||
        (core1 && source_size &&
         raw_size < A53_DMA_AUX_SOURCE_OFF + source_size) ||
        request_size > raw_size ||
        response_size > raw_size - request_size) {
        klog_printf("kstuff-ng: fpkg: [!] SDBGP mailbox preparation or aperture validation failed\n");
        goto out;
    }
    sequence++;
    command = coredump_command(sequence);
    struct deci5s_cmd_hdr *inner = (struct deci5s_cmd_hdr *)
        ((uint8_t *)request + (core1 ? 0x40U : 0U));
    inner->header.timestamp = sceKernelReadTsc();
    /* Direct worker requests keep their stock zero sequence. */
    if (write_count)
        inner->sequence_no = sequence;
    /* SDBGP appends the response after the request. Clear stale packets
     * before each request, including worker invocations. */
    if (core1 || clear_response) {
        uint8_t zero[SDBGP_SCAN_SIZE] = {0};
        failure_stage = "clear response buffer";
        if (kernel_copyin(zero, buffer, sizeof(zero)) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] SDBGP response-buffer clear failed\n");
            goto out;
        }
    }
    failure_stage = "copy source";
    uint32_t source_offset = source_offset_override ?
        source_offset_override : core1 ? A53_DMA_AUX_SOURCE_OFF :
                                         A53_DMA_SOURCE_OFF;
    if (source_offset > raw_size || source_size > raw_size - source_offset) {
        klog_printf("kstuff-ng: fpkg: [!] SDBGP source exceeds DMA aperture\n");
        goto out;
    }
    /* SDK kernel_copyin is backed by a pipe write. Keep each transfer at
     * one page so a large source copy cannot block in write(). */
    for (uint32_t offset = 0; offset < source_size; offset += 0x1000U) {
        uint32_t chunk = source_size - offset;
        if (chunk > 0x1000U)
            chunk = 0x1000U;
        if (kernel_copyin((const uint8_t *)source + offset,
                          buffer + source_offset + offset, chunk) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] SDBGP source copy failed\n");
            goto out;
        }
        if (source_offset_override) {
            uint8_t verify[0x1000];
            if (kernel_copyout(buffer + source_offset + offset,
                               verify, chunk) != 0 ||
                memcmp(verify, (const uint8_t *)source + offset,
                       chunk) != 0) {
                klog_printf("kstuff-ng: fpkg: [!] SDBGP source DMA readback mismatch\n");
                goto out;
            }
        }
    }
    failure_stage = "copy request";
    if (kernel_copyin(request, buffer, request_size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] SDBGP request copy failed\n");
        goto out;
    }
    uint32_t hi = core1 ? 0xfc000U : 0xf7000U;
    uint32_t lo = core1 ? 0xfd000U : 0xf8000U;
    uint32_t sz = core1 ? 0xfe000U : 0xf9000U;
    uint32_t kick = core1 ? 0xfb000U : 0xf6000U;
    uint32_t aperture = far_write ? UINT32_MAX : (uint32_t)raw_size;
    failure_stage = "program mailbox";
    if (kwrite32(g_zcn_bar2 + hi, (uint32_t)(iommu >> 32)) != 0 ||
        kwrite32(g_zcn_bar2 + lo, (uint32_t)iommu) != 0 ||
        kwrite32(g_zcn_bar2 + sz, aperture) != 0 ||
        kwrite32(g_mp4sc + 0x160, sequence) != 0 ||
        kwrite32(g_mp4sc + shadow, command) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] SDBGP mailbox programming failed\n");
        goto out;
    }
    failure_stage = "trigger request";
    submitted = 1;
    if (kwrite32(g_zcn_bar2 + kick, command) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] SDBGP mailbox trigger failed\n");
        goto out;
    }
    struct kevent event;
    struct timespec timeout = {15, 0};
    failure_stage = "wait for response";
    int events = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (events != 1 || (event.flags & EV_ERROR) != 0) {
        if (events == 0) {
            if (!allow_response_timeout)
                klog_printf("kstuff-ng: fpkg: [!] SDBGP mailbox response timeout\n");
            if (allow_response_timeout) {
                /* A53 may have produced the stock response without
                 * delivering the host event. The caller inspects the
                 * response but must not treat the command as complete. */
                uint32_t state = 0, flags = 0;
                if (kread32_checked(g_state_addr, &state) == 0 &&
                    kread32_checked(g_flags_addr, &flags) == 0)
                    klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE response event missing: "
                           "transaction=%lu request=%u state=0x%08x "
                           "flags=0x%08x\n",
                           (unsigned long)transaction, sequence, state, flags);
                if (g_state_addr == g_mp4sc + 0x4ecU) {
                    /* On 13.60 /dev/mp4/dump, d_kqfilter selects +0x760
                     * when state bit 0x08 is set, or +0x768 for bit 0x10.
                     * Snapshot both before FINISH clears the session. */
                    uint64_t event0 = 0, event1 = 0;
                    if (kread64_checked(g_mp4sc + 0x760U, &event0) == 0 &&
                        kread64_checked(g_mp4sc + 0x768U, &event1) == 0)
                        klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE before FINISH event state: "
                               "slot760=0x%llx slot768=0x%llx selected=0x%llx\n",
                               (unsigned long long)event0,
                               (unsigned long long)event1,
                               (unsigned long long)((state & 0x10U) ? event1 :
                                   (state & 0x08U) ? event0 : 0));
                }
                uint8_t response_head[sizeof(struct deci5s_cmd_hdr) +
                                      sizeof(struct sdbgp_command)] = {0};
                if (request_size <= raw_size &&
                    sizeof(response_head) <= raw_size - request_size &&
                    kernel_copyout(buffer + request_size, response_head,
                                   sizeof(response_head)) == 0) {
                    struct deci5s_cmd_hdr outer;
                    struct sdbgp_command response_command;
                    memcpy(&outer, response_head, sizeof(outer));
                    memcpy(&response_command,
                           response_head + sizeof(outer),
                           sizeof(response_command));
                    klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE before FINISH: magic=0x%x "
                           "packet_size=0x%x commands=%u type=0x%x\n",
                           outer.header.magic, outer.header.packet_size,
                           outer.num_commands, response_command.type);
                } else {
                    klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE before FINISH: response snapshot unavailable\n");
                }
                result = 1;
                goto out;
            }
            if (far_write &&
                source_size == MSGBUF_WORKER_UPLOAD_SIZE) {
                /* The response was deliberately placed outside the DMA
                 * buffer. A missing host event does not establish whether
                 * A53 completed the copy. Callers without a worker readback
                 * must treat this result as an incomplete upload. */
                result = 1;
                goto out;
            }
        }
        else if (events < 0)
            klog_perror("kstuff-ng: fpkg: [!] SDBGP mailbox response");
        else
            klog_printf("kstuff-ng: fpkg: [!] SDBGP mailbox event error: %ld\n",
                   (long)event.data);
        goto out;
    }
    if (response_size) {
        failure_stage = "validate stock response";
        if (kernel_copyout(buffer + request_size, response_data,
                            response_size) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] stock response snapshot failed\n");
            goto out;
        }
    }
    for (uint32_t i = 0; i < write_count; i++) {
        if (parse_write_response(response_data, response_size, 0,
                                 sequence, write_count, i,
                                 &write_arguments[i]) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] stock WRITE_MEMORY response validation failed: item=%u/%u\n",
                   i + 1, write_count);
            goto out;
        }
    }
    result = 0;
out:
    if (result < 0 && !quiet_probe) {
        report_transport_failure("SDBGP", transaction, failure_stage,
                                 result, submitted, sequence, command,
                                 shadow);
        failure_reported = 1;
    }
    if (fd >= 0) {
        uint32_t finish[2] = {8, 0};
        if (ioctl(fd, IOCTL_FINISH, finish) < 0) {
            klog_perror("kstuff-ng: fpkg: [!] SDBGP ioctl FINISH");
            if (!submitted && !quiet_probe)
                fpkg_notify_critical(
                    "[!] CRITICAL FPKG install error: SDBGP transaction #%lu "
                    "could not finish; mailbox cleanup is unconfirmed",
                    (unsigned long)transaction);
            if (result >= 0)
                failure_stage = "ioctl FINISH";
            result = -1;
        }
    }
    if (result < 0 && !failure_reported && !quiet_probe)
        report_transport_failure("SDBGP", transaction, failure_stage,
                                 result, submitted, sequence, command,
                                 shadow);
    if (kq >= 0)
        close(kq);
    if (fd >= 0)
        close(fd);
    free(response_data);
    swap_auth(original_auth);
    g_elapsed_ticks += sceKernelReadTsc() - started;
    if (submitted && buffer_out)
        *buffer_out = buffer;
    return result;
}

static int send_sdbgp_packet(void *request, uint32_t request_size,
                               const void *source, uint32_t source_size,
                               int core1, int far_write, uint64_t *buffer_out,
                               const struct deci5s_mem_arg *write_arguments,
                               uint32_t write_count, int worker_invoke) {
    return send_sdbgp_packet_ex(request, request_size, source, source_size,
                                  core1, far_write, buffer_out,
                                  write_arguments, write_count, worker_invoke,
                                  0, 0, 0, 0);
}

static int write_items_on_core(enum a53_core_lane lane,
                               const uint64_t *addresses,
                               const void *const *sources,
                               const uint32_t *sizes, uint32_t count) {
    if (!g_initialized || count == 0 || count > 2 ||
        (lane != A53_CORE_LANE0 && lane != A53_CORE_LANE1))
        return -1;
    for (uint32_t i = 0; i < count; i++)
        if (!sources[i] || sizes[i] == 0 ||
            sizes[i] > SDBGP_MAX_WRITE_CHUNK ||
            addresses[i] > UINT64_MAX - sizes[i])
            return -1;
    const uint32_t prefix_size = lane == A53_CORE_LANE1 ? 0x40U : 0;
    uint32_t inner_size = sizeof(struct deci5s_cmd_hdr);
    for (uint32_t i = 0; i < count; i++)
        inner_size += sizeof(struct sdbgp_write_command) +
                      sizeof(struct deci5s_mem_arg) + round_up_8(sizes[i]);
    uint8_t *raw = calloc(1, prefix_size + inner_size);
    if (!raw)
        return -1;
    if (prefix_size) {
        uint32_t *outer = (uint32_t *)raw;
        outer[0] = DECI5S_MAGIC;
        outer[1] = 0x28U;
        outer[2] = 0x28U;
        outer[0x30U / 4U] = 0x11U;
    }
    struct deci5s_cmd_hdr *inner =
        (struct deci5s_cmd_hdr *)(raw + prefix_size);
    initialize_outer(inner, inner_size, count);
    struct deci5s_mem_arg arguments[2];
    uint8_t *cursor = (uint8_t *)(inner + 1);
    for (uint32_t i = 0; i < count; i++) {
        struct sdbgp_write_command *command =
            (struct sdbgp_write_command *)cursor;
        command->common.self_size = sizeof(*command);
        command->common.total_size = sizeof(*command) +
                                     sizeof(arguments[i]) +
                                     round_up_8(sizes[i]);
        command->common.type = SDBGP_WRITE_MEMORY;
        command->common.command_no = i;
        command->n_args = 1;
        arguments[i] = (struct deci5s_mem_arg) {0};
        arguments[i].self_size = sizeof(arguments[i]);
        arguments[i].access_size = access_size(addresses[i], sizes[i]);
        arguments[i].mem_type = MEM_TYPE_PA_TO_EL3;
        arguments[i].addr = addresses[i];
        arguments[i].size = sizes[i];
        memcpy(cursor + sizeof(*command), &arguments[i], sizeof(arguments[i]));
        memcpy(cursor + sizeof(*command) + sizeof(arguments[i]),
               sources[i], sizes[i]);
        cursor += command->common.total_size;
    }
    int result = send_sdbgp_packet(raw, prefix_size + inner_size,
                                     NULL, 0, lane == A53_CORE_LANE1, 0, NULL,
                                     arguments, count, 0);
    free(raw);
    return result;
}

int a53_transport_write_memory_on_core(enum a53_core_lane lane,
                                       uint64_t address, const void *source,
                                       uint32_t size) {
    return write_items_on_core(lane, &address, &source, &size, 1);
}

int a53_transport_write_memory_pair_on_core(
    enum a53_core_lane lane, const uint64_t addresses[2],
    const void *const sources[2], const uint32_t sizes[2]) {
    if (!addresses || !sources || !sizes)
        return -1;
    return write_items_on_core(lane, addresses, sources, sizes, 2);
}

static int msgbuf_read_mdsr_fields(uint64_t address, uint64_t *offset,
                                  uint64_t *size, uint64_t *last,
                                  uint64_t *count) {
    uint64_t fields[4] = {0};
    if (!offset || !size || !last ||
        kernel_copyout(address, fields,
                       (count ? 4U : 3U) * sizeof(fields[0])) != 0)
        return -1;
    *offset = fields[0];
    *size = fields[1];
    *last = fields[2];
    if (count)
        *count = fields[3];
    return 0;
}

int a53_transport_msgbuf_wait_quiet(void) {
    enum { MAX_READS = 15, QUIET_READS = 3, QUIET_INTERVAL_US = 1000000 };
    const uint64_t magic = 0xcbb3d18a1aa5daefULL;
    uint64_t oberon = 0, magic_600 = 0, magic_700 = 0, magic_780 = 0;
    if (!g_mp4sc ||
        kread64_checked(g_mp4sc + 0x180, &oberon) != 0 ||
        (oberon >> 40) != 0xffffffULL ||
        oberon > UINT64_MAX - 0x780008ULL ||
        kread64_checked(oberon + 0x700000, &magic_700) != 0 ||
        kread64_checked(oberon + 0x780000, &magic_780) != 0)
        return -1;
    uint64_t ds = 0;
    if (magic_700 == magic && magic_780 == magic)
        ds = oberon + 0x700000;
    else if (magic_700 == magic &&
             kread64_checked(oberon + 0x600000, &magic_600) == 0 &&
             magic_600 == magic)
        ds = oberon + 0x600000;
    if (!ds)
        return -1;

    const uint64_t fields = ds + 0x208;
    uint64_t offset, size, last, count;
    if (msgbuf_read_mdsr_fields(fields, &offset, &size, &last, &count) != 0 ||
        offset > 0x10000ULL || size == 0 || size > 0x1000000ULL ||
        last > size || count != 0)
        return -1;

    klog_printf("kstuff-ng: fpkg: Waiting for %u unchanged MDSR reads\n", QUIET_READS);
    unsigned quiet_reads = 0;
    /* The initial snapshot above is read 1 of MAX_READS. */
    for (unsigned read = 2; read <= MAX_READS; read++) {
        usleep(QUIET_INTERVAL_US);
        uint64_t next_offset, next_size, next_last, next_count;
        if (msgbuf_read_mdsr_fields(fields, &next_offset, &next_size,
                                   &next_last, &next_count) != 0 ||
            next_offset > 0x10000ULL || next_size == 0 ||
            next_size > 0x1000000ULL || next_last > next_size ||
            next_count != 0)
            return -1;
        if (next_offset == offset && next_size == size && next_last == last) {
            if (++quiet_reads == QUIET_READS)
                return 0;
        } else {
            quiet_reads = 0;
            klog_printf("kstuff-ng: fpkg: MDSR changed at read %u/%u: "
                   "offset=0x%llx->0x%llx size=0x%llx->0x%llx "
                   "last=0x%llx->0x%llx\n",
                   read, MAX_READS,
                   (unsigned long long)offset,
                   (unsigned long long)next_offset,
                   (unsigned long long)size,
                   (unsigned long long)next_size,
                   (unsigned long long)last,
                   (unsigned long long)next_last);
        }
        offset = next_offset;
        size = next_size;
        last = next_last;
    }
    klog_printf("kstuff-ng: fpkg: [!] MDSR did not stabilize after %u reads\n", MAX_READS);
    return -1;
}

int a53_transport_msgbuf_read_window(uint32_t firmware, uint64_t address,
                                     void *out, uint32_t size) {
    enum { DS_VA = 0x88700000U, PACKET_SIZE = 0x7f98U,
           PAYLOAD_OFF = 0x8000U, SCRATCH_OFF = 0x10000U };
    _Static_assert(PACKET_SIZE + MSGBUF_DECI_PREFIX_SIZE == PAYLOAD_OFF,
                   "GET_MSGBUF read response layout");
    const uint64_t magic = 0xcbb3d18a1aa5daefULL;
    const int fw1160 = firmware == 0x11600000U;
    const struct fpkg_msgbuf_address_profile *profile =
        fpkg_msgbuf_address_profile_for(firmware, g_target);
    if (!profile)
        return -1;
    const uint64_t data_va = profile->dispatch_entry_va & ~0xfffULL;
    const uint64_t table_publish_pa = data_va +
        (fw1160 ? MSGBUF_NEW_TABLE_PUBLISH_OFF_1160 :
                  MSGBUF_NEW_TABLE_PUBLISH_OFF_1200) + 0x87f00000ULL;
    uint64_t dma_size = 0;
    if (!g_initialized || !out || !size || size > 0x3000U ||
        !msgbuf_firmware_supported(firmware) ||
        address > UINT64_MAX - size)
        return -1;
    /* This reader serves only the dispatch snapshot; keep the DMA landing
     * beyond its bounded response. */
    if (address != table_publish_pa - MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX ||
        size != MSGBUF_NEW_TABLE_SNAPSHOT_SIZE) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read 0x%llx+0x%x has no safe landing\n",
               (unsigned long long)address, size);
        return -1;
    }
    const uint64_t landing = data_va + MSGBUF_NEW_TABLE_READ_LANDING_OFF +
                             0x87f00000ULL;
    const uint64_t wanted = landing - address;
    const int dma_read = kread64_checked(g_size_slot, &dma_size);
    if (wanted > 0x10000U || dma_read != 0 ||
        dma_size < PAYLOAD_OFF + wanted + 0x100U) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read bounds: wanted=0x%llx "
               "dma_rc=%d dma_size=0x%llx\n",
               (unsigned long long)wanted, dma_read,
               (unsigned long long)dma_size);
        return -1;
    }

    uint64_t oberon = 0, magic_600 = 0, magic_700 = 0, magic_780 = 0;
    if (!g_mp4sc || kread64_checked(g_mp4sc + 0x180, &oberon) != 0 ||
        (oberon >> 40) != 0xffffffULL ||
        oberon > UINT64_MAX - 0x780008ULL)
        return -1;
    const int read_700 = kread64_checked(oberon + 0x700000, &magic_700);
    const int read_780 = kread64_checked(oberon + 0x780000, &magic_780);
    int read_600 = -1;
    uint64_t ds = 0;
    if (read_700 == 0 && read_780 == 0 &&
        magic_700 == magic && magic_780 == magic)
        ds = oberon + 0x700000;
    else if (read_700 == 0 && magic_700 == magic &&
             (read_600 = kread64_checked(oberon + 0x600000,
                                         &magic_600)) == 0 &&
             magic_600 == magic)
        ds = oberon + 0x600000;
    if (!ds) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read MDSR layout mismatch\n");
        return -1;
    }
    const uint64_t fields = ds + 0x208U;
    const uint64_t ds_va = DS_VA;
    uint64_t saved_offset, saved_size, saved_last, count;
    uint64_t observed_offset, observed_size, observed_last;
    if (msgbuf_read_mdsr_fields(fields, &saved_offset, &saved_size,
                               &saved_last, &count) != 0 ||
        saved_offset > 0x10000ULL || !saved_size ||
        saved_size > 0x1000000ULL || saved_last > saved_size || count != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read MDSR fields are not safe to arm\n");
        return -1;
    }
    if (dma_size < SCRATCH_OFF + 0x1000U ||
        saved_last > dma_size - SCRATCH_OFF - 0x1000U ||
        wanted > dma_size - SCRATCH_OFF - 0x1000U) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read scratch bounds: wanted=0x%llx "
               "saved_last=0x%llx dma_size=0x%llx\n",
               (unsigned long long)wanted,
               (unsigned long long)saved_last,
               (unsigned long long)dma_size);
        return -1;
    }
    uint8_t *response = malloc(MSGBUF_DECI_PREFIX_SIZE + size);
    if (!response)
        return -1;
    const uint64_t offset = address - ds_va;
    const uint64_t scratch_offset =
        (uint64_t)(A53_DMA_BASE_PA + SCRATCH_OFF) - ds_va;
    const uint64_t ring_size = 0x10000000ULL;
    int restored_offset, restored_size, restored_last, restored_scratch;
    int result = -1;
    /* Keep logger writes inside a disposable DMA page while switching the
     * cursor. Only point it at EL3 memory once the safe landing is armed. */
    if (kernel_copyin(&scratch_offset, fields, 8) != 0 ||
        kernel_copyin(&ring_size, fields + 8, 8) != 0 ||
        kernel_copyin(&wanted, fields + 0x10, 8) != 0 ||
        kernel_copyin(&offset, fields, 8) != 0 ||
        msgbuf_read_mdsr_fields(fields, &observed_offset, &observed_size,
                               &observed_last, NULL) != 0 ||
        observed_offset != offset || observed_size != ring_size ||
        observed_last != wanted) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read MDSR arm failed\n");
        goto restore;
    }
    struct {
        struct deci5s_cmd_hdr header;
        struct sdbgp_read_command command;
    } packet;
    _Static_assert(sizeof(packet) == 0x60U,
                   "GET_MSGBUF lane0 read request ABI");
    memset(&packet, 0, sizeof(packet));
    initialize_outer(&packet.header, sizeof(packet), 1);
    packet.header.header.packet_size = PACKET_SIZE;
    packet.command.common.self_size = sizeof(packet.command);
    packet.command.common.total_size = sizeof(packet.command);
    packet.command.common.type = SDBGP_GET_MSGBUF;
    uint64_t buffer = 0;
    if (send_sdbgp_packet(&packet, sizeof(packet),
                            NULL, 0, 0, 0,
                            &buffer, NULL, 0, 0) != 0 || !buffer) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF safe-window read command failed\n");
        goto restore;
    }
    struct deci5s_cmd_hdr response_header;
    uint32_t text_size;
    if (kernel_copyout(buffer + PACKET_SIZE, response,
                       MSGBUF_DECI_PREFIX_SIZE + size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF safe-window response copy failed\n");
        goto restore;
    }
    memcpy(&response_header, response, sizeof(response_header));
    if (response_header.header.magic != DECI5S_MAGIC) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF safe-window response header failed\n");
        goto restore;
    }
    memcpy(&text_size, response + 0x60, sizeof(text_size));
    if (text_size < wanted || text_size > wanted + 0x1000U) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF safe-window response body failed\n");
        goto restore;
    }
    memcpy(out, response + MSGBUF_DECI_PREFIX_SIZE, size);
    result = 0;
restore:
    restored_scratch = kernel_copyin(&scratch_offset, fields, 8);
    restored_last = kernel_copyin(&saved_last, fields + 0x10, 8);
    restored_size = kernel_copyin(&saved_size, fields + 8, 8);
    restored_offset = kernel_copyin(&saved_offset, fields, 8);
    if (restored_scratch != 0 || restored_offset != 0 ||
        restored_size != 0 || restored_last != 0 ||
        msgbuf_read_mdsr_fields(fields, &observed_offset, &observed_size,
                               &observed_last, NULL) != 0 ||
        observed_offset != saved_offset || observed_size != saved_size ||
        observed_last != saved_last) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF read MDSR restoration failed\n");
        fpkg_notify_critical(
            "[!] CRITICAL FPKG install error: GET_MSGBUF MDSR state "
            "could not be restored; reboot before another attempt");
        result = -1;
    }
    free(response);
    return result;
}

static int msgbuf_cache_sync_on_core(uint32_t firmware, int core1,
                                     int quiet) {
    /* The stock 11.60 READ_MEMORY handler cleans and invalidates D-cache
     * before its source-range check. This behavior is not established here
     * for every later firmware: status 0x20 proves a response, not cache
     * maintenance. Table publication leaves READ_MEMORY available. */
    struct {
        uint32_t outer[0x40U / 4U];
        struct deci5s_cmd_hdr header;
        struct sdbgp_read_command command;
        struct deci5s_mem_arg argument;
    } packet;
    _Static_assert(sizeof(packet) == 0xb8U,
                   "GET_MSGBUF core1 cache-sync request ABI");
    /* The 12+ READ_MEMORY whitelist excludes the EL3 dispatch table.
     * VA 0x1000 is mapped executable code in the pinned 11.60+ images and
     * lies inside the 12+ allowed range. Require a live 8-byte transfer. */
    const uint64_t address = 0x1000ULL;
    if (!msgbuf_firmware_supported(firmware))
        return -1;
    memset(&packet, 0, sizeof(packet));
    packet.outer[0] = DECI5S_MAGIC;
    packet.outer[1] = 0x28U;
    packet.outer[2] = 0x28U;
    packet.outer[0x30U / 4U] = 0x11U;
    initialize_outer(&packet.header, sizeof(packet) - 0x40U, 1);
    packet.command.common.self_size = sizeof(packet.command);
    packet.command.common.total_size = sizeof(packet.command) +
                                       sizeof(packet.argument);
    packet.command.common.type = SDBGP_READ_MEMORY;
    packet.command.n_args = 1;
    packet.argument.self_size = sizeof(packet.argument);
    packet.argument.access_size = access_size(address, 8);
    packet.argument.mem_type = MEM_TYPE_PA_TO_EL3;
    packet.argument.addr = address;
    packet.argument.size = 8;
    uint64_t buffer = 0;
    void *request = core1 ? (void *)&packet :
        (void *)&packet.header;
    const size_t request_size = core1 ? sizeof(packet) :
        sizeof(packet) - sizeof(packet.outer);
    if (send_sdbgp_packet_ex(request, request_size, NULL, 0, core1, 0,
                               &buffer, NULL, 0, 0, 0, 0, 1, quiet) != 0 ||
        !buffer) {
        if (!quiet)
            klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY core%d cache-sync command failed\n", core1);
        return -2;
    }
    uint8_t raw[0x400];
    const size_t response_off = request_size;
    struct sdbgp_response_view view;
    struct sdbgp_command command;
    size_t command_off;
    struct sdbgp_read_result result;
    if (kernel_copyout(buffer, raw, sizeof(raw)) != 0) {
        if (!quiet)
            klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY core%d cache-sync response copyout failed\n",
                   core1);
        return -1;
    }
    const char *invalid_stage = NULL;
    if (locate_sdbgp_response(raw, sizeof(raw), response_off, 0, 1,
                              &view) != 0)
        invalid_stage = "envelope";
    else if (find_response_command(raw, &view, 0, SDBGP_RES_READ_MEMORY,
                                   &command_off, &command) != 0)
        invalid_stage = "command";
    else if (command.self_size > command.total_size ||
             sizeof(result) > command.total_size - command.self_size ||
             command_off + command.self_size + sizeof(result) >
                 view.packet_end)
        invalid_stage = "result bounds";
    if (invalid_stage) {
        if (!quiet)
            klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY core%d cache-sync response invalid: %s\n",
                   core1, invalid_stage);
        if (!quiet && strcmp(invalid_stage, "command") == 0) {
            struct sdbgp_command observed;
            memcpy(&observed, raw + view.commands_offset,
                   sizeof(observed));
            klog_printf("kstuff-ng: fpkg: [cache-sync] core%d response type=0x%08x expected=0x%08x\n",
                   core1, observed.type, SDBGP_RES_READ_MEMORY);
        }
        return -1;
    }
    memcpy(&result, raw + command_off + command.self_size, sizeof(result));
    if (result.self_size != sizeof(result) ||
        result.access_and_type !=
            (access_size(address, 8) | (MEM_TYPE_PA_TO_EL3 << 8)) ||
        result.addr != address || result.requested != 8 ||
        result.status != 0 || result.transferred != 8 ||
        command_off + command.self_size + sizeof(result) + 8U >
            command_off + command.total_size) {
        if (!quiet)
            klog_printf("kstuff-ng: fpkg: [!] READ_MEMORY core%d cache-sync result invalid: "
                   "status=0x%x transferred=0x%llx addr=0x%llx\n",
                   core1, result.status, (unsigned long long)result.transferred,
                   (unsigned long long)result.addr);
        return -1;
    }
    uint64_t value;
    memcpy(&value, raw + command_off + command.self_size + sizeof(result),
           sizeof(value));
    if (!quiet)
        klog_printf("kstuff-ng: fpkg: [cache-sync] core%d READ_MEMORY 0x%llx: status=0 "
               "transferred=8 value=0x%016llx\n", core1,
               (unsigned long long)address, (unsigned long long)value);
    return 0;
}

int a53_transport_msgbuf_core0_cache_sync_quiet(uint32_t firmware) {
    return msgbuf_cache_sync_on_core(firmware, 0, 1);
}

int a53_transport_msgbuf_core1_cache_sync_quiet(uint32_t firmware) {
    return msgbuf_cache_sync_on_core(firmware, 1, 1);
}

int a53_transport_msgbuf_far_write(uint32_t firmware, uint64_t target,
                                   const void *source, uint32_t source_size,
                                   uint32_t read_size) {
    enum { DS_VA = 0x88700000U, DMA_BUFFER_BOUND = 0x80a8U };
    _Static_assert(((uint64_t)MSGBUF_DMA_SOURCE_PA -
                    0x88700000ULL) == 0xffffffffef904000ULL,
                   "GET_MSGBUF MDSR source offset must wrap in 64 bits");
    const uint64_t magic = 0xcbb3d18a1aa5daefULL;
    const struct fpkg_msgbuf_address_profile *profile =
        fpkg_msgbuf_address_profile_for(firmware, g_target);
    const uint64_t expected_target = profile ?
        profile->worker_va + 0x87f00000ULL : 0;
    if (!profile || !msgbuf_firmware_supported(firmware) ||
        target != expected_target ||
        target < MSGBUF_DECI_PREFIX_SIZE ||
        target + source_size > ((expected_target + 0xfffU) & ~0xfffULL)) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF landing exceeds the verified page tail\n");
        return -2;
    }
    uint64_t oberon = 0, magic_600 = 0, magic_700 = 0, magic_780 = 0;
    if (!g_initialized || !g_mp4sc ||
        kread64_checked(g_mp4sc + 0x180, &oberon) != 0 ||
        (oberon >> 40) != 0xffffffULL ||
        oberon > UINT64_MAX - 0x780008ULL) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF Oberon window preflight failed\n");
        return -2;
    }
    /* The MP4 driver supplies the host mapping. The A53 MM_MDSR VA stays
     * 0x88700000, but the host window is not necessarily dmap+0x60700000.
     * Confirm both MDSR headers before choosing either known layout. */
    int read_700 = kread64_checked(oberon + 0x700000, &magic_700);
    int read_780 = kread64_checked(oberon + 0x780000, &magic_780);
    int read_600 = -1;
    uint64_t ds;
    if (read_700 == 0 && read_780 == 0 &&
        magic_700 == magic && magic_780 == magic)
        ds = oberon + 0x700000;
    else if (read_700 == 0 && magic_700 == magic &&
             (read_600 = kread64_checked(oberon + 0x600000,
                                         &magic_600)) == 0 &&
             magic_600 == magic)
        ds = oberon + 0x600000;
    else {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF MDSR layout mismatch: oberon=0x%llx "
               "+600=%d/0x%llx +700=%d/0x%llx +780=%d/0x%llx\n",
               (unsigned long long)oberon,
               read_600, (unsigned long long)magic_600,
               read_700, (unsigned long long)magic_700,
               read_780, (unsigned long long)magic_780);
        return -2;
    }
    const uint64_t fields = ds + 0x208;
    const uint64_t offset = (uint64_t)MSGBUF_DMA_SOURCE_PA -
                            (uint64_t)DS_VA;
    const uint64_t ring_size = 0x10000000ULL;
    const uint64_t requested = read_size;
    uint64_t saved_offset, saved_size, saved_last, count, dma_size;
    uint64_t observed_offset, observed_size, observed_last;
    int restore_offset, restore_size, restore_last;
    struct {
        struct deci5s_cmd_hdr header;
        struct sdbgp_read_command command;
    } packet;
    const uint64_t payload_offset = A53_DMA_BASE_PA + 0x68U;
    if (!source || source_size != MSGBUF_WORKER_UPLOAD_SIZE ||
        read_size != MSGBUF_WORKER_UPLOAD_SIZE ||
        target <= payload_offset ||
        target - payload_offset > UINT32_MAX ||
        kread64_checked(g_size_slot, &dma_size) != 0 ||
        dma_size < DMA_BUFFER_BOUND) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF upload parameters rejected\n");
        return -2;
    }
    if (msgbuf_read_mdsr_fields(fields, &saved_offset, &saved_size,
                               &saved_last, &count) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF MDSR field snapshot failed\n");
        return -2;
    }
    if (saved_offset > 0x10000ULL || saved_size == 0 ||
        saved_size > 0x1000000ULL || saved_last > saved_size) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF MDSR fields implausible: "
               "offset=0x%llx size=0x%llx last=0x%llx\n",
               (unsigned long long)saved_offset,
               (unsigned long long)saved_size,
               (unsigned long long)saved_last);
        return -2;
    }
    if (count != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF MDSR ring count=%llu "
               "offset=0x%llx size=0x%llx last=0x%llx; "
               "unwrapped upload is unsafe\n",
               (unsigned long long)count,
               (unsigned long long)saved_offset,
               (unsigned long long)saved_size,
               (unsigned long long)saved_last);
        return -2;
    }
    int result = -1;
    if (kernel_copyin(&offset, fields, 8) != 0 ||
        kernel_copyin(&ring_size, fields + 8, 8) != 0 ||
        kernel_copyin(&requested, fields + 0x10, 8) != 0 ||
        msgbuf_read_mdsr_fields(fields, &observed_offset, &observed_size,
                               &observed_last, NULL) != 0 ||
        observed_offset != offset || observed_size != ring_size ||
        observed_last != requested) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF MDSR arm failed\n");
        goto restore;
    }
    memset(&packet, 0, sizeof(packet));
    initialize_outer(&packet.header, sizeof(packet), 1);
    packet.command.common.self_size = sizeof(packet.command);
    packet.command.common.total_size = sizeof(packet.command);
    packet.command.common.type = SDBGP_GET_MSGBUF;
    /* The caller requires the host completion event before publishing a branch. */
    packet.header.header.packet_size = (uint32_t)(target - payload_offset);
    result = send_sdbgp_packet(&packet, sizeof(packet), source, source_size,
                                 0, 1, NULL, NULL, 0, 0);
restore:
    restore_offset = kernel_copyin(&saved_offset, fields, 8);
    restore_size = kernel_copyin(&saved_size, fields + 8, 8);
    restore_last = kernel_copyin(&saved_last, fields + 0x10, 8);
    if (restore_offset != 0 || restore_size != 0 || restore_last != 0 ||
        msgbuf_read_mdsr_fields(fields, &observed_offset, &observed_size,
                               &observed_last, NULL) != 0 ||
        observed_offset != saved_offset || observed_size != saved_size ||
        observed_last != saved_last) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF MDSR restoration failed\n");
        result = -1;
    }
    return result;
}

struct msgbuf_mdsr_state {
    uint64_t fields;
    uint64_t ds_va;
    uint64_t saved_offset;
    uint64_t saved_size;
    uint64_t saved_last;
};

static int msgbuf_mdsr_snapshot(struct msgbuf_mdsr_state *state,
                                uint64_t dma_size) {
    uint64_t count;
    if (msgbuf_read_mdsr_fields(state->fields, &state->saved_offset,
                               &state->saved_size, &state->saved_last,
                               &count) != 0 ||
        state->saved_offset > 0x10000ULL || !state->saved_size ||
        state->saved_size > 0x1000000ULL ||
        state->saved_last > state->saved_size || count != 0 ||
        dma_size < 0x14000U + 0x1000U ||
        state->saved_last > dma_size - 0x14000U - 0x1000U)
        return -1;
    return 0;
}

static int msgbuf_mdsr_arm(const struct msgbuf_mdsr_state *state,
                           uint64_t source_pa, uint64_t requested) {
    const uint64_t offset = source_pa - state->ds_va;
    const uint64_t scratch_offset = (source_pa + 0x4000U) - state->ds_va;
    const uint64_t ring_size = 0x10000000ULL;
    uint64_t observed_offset, observed_size, observed_last;
    if (kernel_copyin(&scratch_offset, state->fields, 8) != 0 ||
        kernel_copyin(&ring_size, state->fields + 8, 8) != 0 ||
        kernel_copyin(&requested, state->fields + 0x10, 8) != 0 ||
        kernel_copyin(&offset, state->fields, 8) != 0 ||
        msgbuf_read_mdsr_fields(state->fields, &observed_offset,
                               &observed_size, &observed_last, NULL) != 0 ||
        observed_offset != offset || observed_size != ring_size ||
        observed_last != requested)
        return -1;
    return 0;
}

static int msgbuf_mdsr_restore(const struct msgbuf_mdsr_state *state,
                               uint64_t source_pa) {
    const uint64_t scratch_offset = (source_pa + 0x4000U) - state->ds_va;
    const int restored_scratch = kernel_copyin(&scratch_offset, state->fields, 8);
    const int restored_last = kernel_copyin(&state->saved_last,
                                            state->fields + 0x10, 8);
    const int restored_size = kernel_copyin(&state->saved_size,
                                            state->fields + 8, 8);
    const int restored_offset = kernel_copyin(&state->saved_offset,
                                              state->fields, 8);
    uint64_t observed_offset, observed_size, observed_last;
    if (restored_scratch != 0 || restored_last != 0 ||
        restored_size != 0 || restored_offset != 0 ||
        msgbuf_read_mdsr_fields(state->fields, &observed_offset,
                               &observed_size, &observed_last, NULL) != 0 ||
        observed_offset != state->saved_offset ||
        observed_size != state->saved_size ||
        observed_last != state->saved_last)
        return -1;
    return 0;
}

static int msgbuf_publish_data_on_lane(uint32_t firmware, uint64_t data_pa,
                                       const void *source, uint32_t size) {
    enum { WRAPPER_SIZE = 0x40U, PROBE_PAYLOAD_OFF = 0x20000U };
    const uint64_t magic = 0xcbb3d18a1aa5daefULL;
    const uint64_t source_pa = A53_DMA_BASE_PA + 0x10000ULL;
    const struct fpkg_msgbuf_address_profile *profile =
        fpkg_msgbuf_address_profile_for(firmware, g_target);
    if (!profile)
        return -2;
    /* Publish through lane0, the same lane that stages the worker. */
    const int lane1 = 0;
    const uint64_t expected_pa =
        (profile->dispatch_entry_va & ~0xfffULL) +
          (firmware == 0x11600000U ?
           MSGBUF_NEW_TABLE_PUBLISH_OFF_1160 :
           MSGBUF_NEW_TABLE_PUBLISH_OFF_1200) + 0x87f00000ULL;
    const uint32_t expected_size = MSGBUF_NEW_TABLE_PUBLISH_SIZE;
    uint64_t buffer, dma_size, oberon;
    uint64_t magic_600, magic_700, magic_780;
    if (!g_initialized ||
        !source ||
        !msgbuf_firmware_supported(firmware) ||
        data_pa != expected_pa || size != expected_size ||
        kread64_checked(g_buffer_slot, &buffer) != 0 ||
        kread64_checked(g_size_slot, &dma_size) != 0 ||
        dma_size < PROBE_PAYLOAD_OFF + size + 0x100U ||
        (buffer >> 40) != 0xffffffULL || (buffer & 0xfffffULL) != 0 ||
        !g_mp4sc || kread64_checked(g_mp4sc + 0x180, &oberon) != 0 ||
        (oberon >> 40) != 0xffffffULL ||
        oberon > UINT64_MAX - 0x780008ULL)
        return -2;
    if (kread64_checked(oberon + 0x700000, &magic_700) != 0 ||
        kread64_checked(oberon + 0x780000, &magic_780) != 0)
        return -2;
    uint64_t ds = 0;
    if (magic_700 == magic && magic_780 == magic)
        ds = oberon + 0x700000;
    else if (magic_700 == magic &&
             kread64_checked(oberon + 0x600000, &magic_600) == 0 &&
             magic_600 == magic)
        ds = oberon + 0x600000;
    if (!ds)
        return -2;
    struct msgbuf_mdsr_state mdsr = {
        .fields = ds + (lane1 ? 0x80000U : 0U) + 0x208,
        .ds_va = lane1 ? 0x88780000ULL : 0x88700000ULL,
    };
    if (msgbuf_mdsr_snapshot(&mdsr, dma_size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF lane%d MDSR fields are not safe to arm\n", lane1);
        return -2;
    }
    int result = -2;
    if (msgbuf_mdsr_arm(&mdsr, source_pa, size) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF lane%d publication MDSR arm failed\n", lane1);
        goto restore;
    }
    struct {
        uint32_t outer[WRAPPER_SIZE / 4U];
        struct deci5s_cmd_hdr header;
        struct sdbgp_read_command command;
    } publication;
    _Static_assert(sizeof(publication) == 0xa0U,
                   "GET_MSGBUF lane publication storage ABI");
    memset(&publication, 0, sizeof(publication));
    if (lane1) {
        publication.outer[0] = DECI5S_MAGIC;
        publication.outer[1] = 0x28U;
        publication.outer[2] = 0x28U;
        publication.outer[0x30U / 4U] = 0x11U;
    }
    initialize_outer(&publication.header,
                     sizeof(publication) - WRAPPER_SIZE, 1);
    publication.header.header.packet_size =
        (uint32_t)(data_pa - MSGBUF_DECI_PREFIX_SIZE -
                   (lane1 ? WRAPPER_SIZE : 0U) - A53_DMA_BASE_PA);
    publication.command.common.self_size = sizeof(publication.command);
    publication.command.common.total_size = sizeof(publication.command);
    publication.command.common.type = SDBGP_GET_MSGBUF;
    result = send_sdbgp_packet_ex((uint8_t *)&publication +
                                        (lane1 ? 0U : WRAPPER_SIZE),
                                    sizeof(publication) -
                                        (lane1 ? 0U : WRAPPER_SIZE),
                                    source, size, lane1, 1, NULL, NULL, 0, 0,
                                    0x10000U, 0, 0, 0);
restore:
    if (msgbuf_mdsr_restore(&mdsr, source_pa) != 0) {
        fpkg_notify_critical("[!] CRITICAL FPKG install error: GET_MSGBUF data "
                            "publication left MDSR state uncertain");
        result = -1;
    }
    return result;
}

int a53_transport_msgbuf_publish_data(uint32_t firmware, uint64_t data_pa,
                                      const void *source, uint32_t size) {
    return msgbuf_publish_data_on_lane(firmware, data_pa, source, size);
}


struct fpkg_backtrace_packet {
    uint32_t outer[16];
    struct deci5s_cmd_hdr header;
    struct sdbgp_read_command command;
    uint64_t reserved;
};
_Static_assert(sizeof(struct fpkg_backtrace_packet) == 0xa8,
               "GET_BACKTRACE request ABI");
_Static_assert(sizeof(struct fpkg_backtrace_packet) +
                   sizeof(struct fpkg_bootstrap_deci_plan) +
                   MSGBUF_NEW_TABLE_SNAPSHOT_SIZE +
                   sizeof(struct deci5s_cmd_hdr) + 0x28U <=
                   SDBGP_SCAN_SIZE,
               "GET_BACKTRACE request and response fit the DECI aperture");

static struct fpkg_backtrace_packet *build_backtrace_packet(
        const void *plan, uint32_t plan_size) {
    if (!plan || plan_size < sizeof(struct fpkg_bootstrap_deci_plan) ||
        plan_size > SDBGP_SCAN_SIZE - sizeof(struct fpkg_backtrace_packet) -
                    sizeof(struct deci5s_cmd_hdr) - 0x28U)
        return NULL;
    struct fpkg_backtrace_packet *packet =
        calloc(1, sizeof(*packet) + plan_size);
    if (!packet)
        return NULL;
    packet->outer[0] = DECI5S_MAGIC;
    packet->outer[1] = 0x28U;
    packet->outer[2] = 0x28U;
    packet->outer[0x30U / 4U] = 0x11U;
    initialize_outer(&packet->header,
                     sizeof(*packet) - 0x40U + plan_size, 1);
    packet->command.common.self_size = sizeof(packet->command) +
                                        sizeof(packet->reserved);
    packet->command.common.total_size =
        packet->command.common.self_size + plan_size;
    packet->command.common.type = SDBGP_GET_BACKTRACE;
    memcpy(packet + 1, plan, plan_size);
    return packet;
}

static int read_worker_deci_result(uint64_t buffer, uint32_t request_size,
                                   uint64_t nonce,
                                   struct fpkg_bootstrap_worker_result *out) {
    enum { WORKER_RESPONSE_SIZE = sizeof(struct sdbgp_command) +
                                  sizeof(struct fpkg_bootstrap_deci_result) };
    uint8_t raw[SDBGP_SCAN_SIZE];
    struct sdbgp_response_view view;
    struct sdbgp_command response;
    size_t response_off = 0;
    if (!buffer || !out ||
        request_size > sizeof(raw) - sizeof(struct deci5s_cmd_hdr) -
                       WORKER_RESPONSE_SIZE)
        return -1;
    const size_t response_cap = sizeof(raw) - request_size;
    if (kernel_copyout(buffer + request_size, raw, response_cap) != 0 ||
        locate_sdbgp_response(raw, response_cap, 0, 0, 1,
                              &view) != 0 ||
        find_response_command(raw, &view, 0, SDBGP_RES_GET_BACKTRACE,
                              &response_off, &response) != 0 ||
        response.packet_no != 0 || response.flags != 0)
        return -1;

    /* Stock GET_BACKTRACE reserves an extra 0x18-byte body before its stack
     * frames. The worker returns exactly WORKER_RESPONSE_SIZE bytes. The
     * caller also requires a completed transport before retrying. */
    if (response.total_size >= WORKER_RESPONSE_SIZE + 0x18U &&
        response.self_size <= WORKER_RESPONSE_SIZE) {
        uint64_t response_nonce;
        memcpy(&response_nonce, raw + response_off +
               sizeof(struct sdbgp_command), sizeof(response_nonce));
        return response_nonce == nonce ? -1 : 1;
    }
    if (response.self_size != WORKER_RESPONSE_SIZE ||
        response.total_size != WORKER_RESPONSE_SIZE)
        return -1;
    struct fpkg_bootstrap_deci_result deci;
    memcpy(&deci, raw + response_off + sizeof(struct sdbgp_command),
           sizeof(deci));
    /* A worker-sized response without its marker may be an interrupted
     * worker. Only the longer stock response permits a second invocation. */
    return fpkg_bootstrap_decode_deci_result(&deci, nonce, out);
}

static int invoke_backtrace_on_core(
        uint32_t firmware, const void *plan, uint32_t plan_size,
        uint64_t nonce, struct fpkg_bootstrap_worker_result *out, int core1,
        int write_backend) {
    if (!out || (!write_backend && !msgbuf_firmware_supported(firmware)))
        return -1;
    memset(out, 0, sizeof(*out));
    struct fpkg_backtrace_packet *packet =
        build_backtrace_packet(plan, plan_size);
    if (!packet)
        return -1;
    void *request = core1 ? (void *)packet : (void *)&packet->header;
    const uint32_t request_size = sizeof(*packet) + plan_size -
                                  (core1 ? 0U : 0x40U);
    uint64_t buffer = 0;
    const int sent = send_sdbgp_packet_ex(
        request, request_size, NULL, 0, core1, 0, &buffer,
        NULL, 0, write_backend && core1, 0, !write_backend, !core1, 0);
    const int decoded = sent == 0 ?
        read_worker_deci_result(buffer, request_size, nonce, out) : -1;
    free(packet);
    if (sent == 0 && decoded == 0)
        return 0;
    if (sent == 0 && decoded == 1)
        return 1;
    klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE DECI worker result "
                "unconfirmed: lane=%d transport=%d decoded=%d; reboot required\n",
                core1, sent, decoded);
    return -1;
}

static int invoke_backtrace_pair(
        uint32_t firmware, const void *plan, uint32_t plan_size,
        uint64_t nonce, struct fpkg_bootstrap_worker_result *out,
        enum a53_core_lane *executed_lane, int write_backend) {
    int result = invoke_backtrace_on_core(
        firmware, plan, plan_size, nonce, out, 1, write_backend);
    if (result == 0 && executed_lane)
        *executed_lane = A53_CORE_LANE1;
    if (result != 1)
        return result;
    klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE stock response on lane1; "
                "retrying worker on lane0\n");
    result = invoke_backtrace_on_core(
        firmware, plan, plan_size, nonce, out, 0, write_backend);
    if (result == 0 && executed_lane)
        *executed_lane = A53_CORE_LANE0;
    return result;
}

int a53_transport_msgbuf_invoke_backtrace(
        uint32_t firmware, const void *plan, uint32_t plan_size,
        uint64_t nonce, struct fpkg_bootstrap_worker_result *out,
        enum a53_core_lane *executed_lane) {
    return invoke_backtrace_pair(firmware, plan, plan_size, nonce, out,
                                 executed_lane, 0);
}

int a53_transport_write_worker_invoke(const void *plan,
                                      uint32_t plan_size,
                                      struct fpkg_bootstrap_worker_result *out,
                                      enum a53_core_lane *executed_lane) {
    if (!plan || plan_size != sizeof(struct fpkg_bootstrap_deci_plan))
        return -1;
    return invoke_backtrace_pair(
        0, plan, plan_size,
        ((const struct fpkg_bootstrap_deci_plan *)plan)->nonce, out,
        executed_lane, 1);
}

