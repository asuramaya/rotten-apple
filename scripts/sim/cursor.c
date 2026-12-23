/* Put a 64x64 half-green, half-clear pointer at (600,400) for five seconds,
 * through the same kernel path a desktop's pointer takes. If there is a second
 * screen, first paint it blue and red and leave the same pointer on it at
 * (200,100): each screen must keep its own. */
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define TRY(what, call) if ((call) < 0) { perror(what); return 1; }

static int second(int fd, uint32_t crtc, uint32_t conn, uint32_t pointer) {
    struct drm_mode_modeinfo modes[64];
    struct drm_mode_get_connector g = {.connector_id = conn, .count_modes = 64, .modes_ptr = (uintptr_t)modes};
    TRY("connector", ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &g));
    if (g.connection != 1) return 0;
    if (g.count_modes < 1 || g.count_modes > 64) { puts("second monitor: no modes"); return 1; }
    struct drm_mode_create_dumb d = {.width = modes[0].hdisplay, .height = modes[0].vdisplay, .bpp = 32};
    TRY("dumb", ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &d));
    struct drm_mode_map_dumb m = {.handle = d.handle};
    TRY("map", ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &m));
    uint32_t *p = mmap(0, d.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, m.offset);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    for (uint32_t y = 0; y < d.height; y++)
        for (uint32_t x = 0; x < d.width; x++) p[y * d.pitch / 4 + x] = x < d.width / 2 ? 0x0000ff : 0xff0000;
    struct drm_mode_fb_cmd f = {.width = d.width, .height = d.height, .pitch = d.pitch, .bpp = 32, .depth = 24, .handle = d.handle};
    TRY("fb", ioctl(fd, DRM_IOCTL_MODE_ADDFB, &f));
    struct drm_mode_crtc c = {.set_connectors_ptr = (uintptr_t)&conn, .count_connectors = 1, .crtc_id = crtc,
        .fb_id = f.fb_id, .mode_valid = 1, .mode = modes[0]};
    TRY("setcrtc", ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &c));
    struct drm_mode_cursor2 k = {.flags = DRM_MODE_CURSOR_BO | DRM_MODE_CURSOR_MOVE, .crtc_id = crtc,
        .x = 200, .y = 100, .width = 64, .height = 64, .handle = pointer};
    TRY("second cursor", ioctl(fd, DRM_IOCTL_MODE_CURSOR2, &k));
    return 0;
}

int main(void) {
    int fd = open("/dev/dri/card0", O_RDWR);
    TRY("open", fd);
    uint32_t crtcs[8] = {0}, conns[8] = {0};
    struct drm_mode_card_res res = {.count_crtcs = 8, .crtc_id_ptr = (uintptr_t)crtcs,
        .count_connectors = 8, .connector_id_ptr = (uintptr_t)conns};
    TRY("resources", ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res));
    struct drm_mode_create_dumb d = {.width = 64, .height = 64, .bpp = 32};
    TRY("dumb", ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &d));
    struct drm_mode_map_dumb m = {.handle = d.handle};
    TRY("map", ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &m));
    uint32_t *p = mmap(0, d.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, m.offset);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    for (int y = 0; y < 64; y++)
        for (int x = 0; x < 64; x++) p[y * d.pitch / 4 + x] = x < 32 ? 0xff00ff00 : 0;
    uint32_t crtc = crtcs[0];
    if (res.count_connectors > 1 && second(fd, crtcs[1], conns[1], d.handle)) return 1;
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
