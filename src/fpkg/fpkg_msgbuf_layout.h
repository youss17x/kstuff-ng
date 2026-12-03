#ifndef FPKG_MSGBUF_LAYOUT_H
#define FPKG_MSGBUF_LAYOUT_H
#include "fpkg_bootstrap_layout.h"

/* GET_MSGBUF uses the MP4 DMA aperture to upload the worker. */
#define FPKG_MSGBUF_RECORD_COUNT FPKG_BOOTSTRAP_COUNT
#define FPKG_MSGBUF_GUARD_COUNT FPKG_BOOTSTRAP_GUARDS
#define FPKG_MSGBUF_PLAINTEXT_END FPKG_BOOTSTRAP_PLAINTEXT_END
#define FPKG_MSGBUF_CAVES_END FPKG_BOOTSTRAP_CAVES_END
#define FPKG_MSGBUF_INTERNAL_END FPKG_BOOTSTRAP_INTERNAL_END
#define A53_DMA_BASE_PA 0x78000000
#define MSGBUF_DMA_SOURCE_PA 0x78004000
/* The 0x68-byte DECI response prefix is shared by the 11.60+ profiles. */
#define MSGBUF_DECI_PREFIX_SIZE 0x68

/* 11.60+ stages the same worker in the free tail of the dev-loader text
 * page. The next mapped segment begins at 0x123000/0x124000 respectively. */
#define MSGBUF_NEW_WORKER_VA_1160 0x122608
#define MSGBUF_NEW_WORKER_VA_1200 0x123608
/* Devkit 12.x/13.x text extends through 0x12459c. */
#define MSGBUF_NEW_WORKER_VA_12_13_DEVKIT 0x124688
#define MSGBUF_NEW_MAX_LANDING_SPAN 0x9e0
/* Publish the command type, size, and handler of GET_BACKTRACE. Stock SDBG
 * dispatch looks up the type at entry+8 and calls the handler at entry+0x18;
 * its first word is not needed before the worker restores the full window.
 * The response header and bounded suffix are saved beside the worker. */
#define MSGBUF_NEW_TABLE_PUBLISH_OFF_1160 0x258U
#define MSGBUF_NEW_TABLE_PUBLISH_OFF_1200 0x260U
#define MSGBUF_NEW_TABLE_PUBLISH_SIZE 0x18U
#define MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX 0x90U
#define MSGBUF_NEW_TABLE_SNAPSHOT_SIZE 0x290U
#define MSGBUF_NEW_TABLE_READ_LANDING_OFF 0x500U
#define MSGBUF_WORKER_UPLOAD_SIZE FPKG_BOOTSTRAP_WORKER_SIZE

#endif
