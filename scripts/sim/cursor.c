/* Put a 64x64 half-green, half-clear pointer at (600,400) for five seconds,
 * through the same kernel path a desktop's pointer takes. */
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define TRY(what, call) if ((call) < 0) { perror(what); return 1; }

int main(void) {
    int fd = open("/dev/dri/card0", O_RDWR);
    TRY("open", fd);
    uint32_t crtc = 0;
    struct drm_mode_card_res res = {.count_crtcs = 1, .crtc_id_ptr = (uintptr_t)&crtc};
    TRY("resources", ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res));
    struct drm_mode_create_dumb d = {.width = 64, .height = 64, .bpp = 32};
    TRY("dumb", ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &d));
    struct drm_mode_map_dumb m = {.handle = d.handle};
    TRY("map", ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &m));
    uint32_t *p = mmap(0, d.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, m.offset);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    for (int y = 0; y < 64; y++)
        for (int x = 0; x < 64; x++) p[y * d.pitch / 4 + x] = x < 32 ? 0xff00ff00 : 0;
    struct drm_mode_cursor2 c = {.flags = DRM_MODE_CURSOR_BO | DRM_MODE_CURSOR_MOVE, .crtc_id = crtc,
        .x = 100, .y = 100, .width = 64, .height = 64, .handle = d.handle};
    TRY("cursor", ioctl(fd, DRM_IOCTL_MODE_CURSOR2, &c));
    sleep(1);
    c.flags = DRM_MODE_CURSOR_MOVE; c.x = 600; c.y = 400;
    TRY("move", ioctl(fd, DRM_IOCTL_MODE_CURSOR2, &c));
    sleep(5);
    puts("SIMGUEST cursor shown");
    return 0;
}
