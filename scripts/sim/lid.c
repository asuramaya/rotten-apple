/* A laptop lid for a machine that has none: closed from the start, and opened
 * once the computer has slept (it cannot open while everything is frozen).
 * Ends half a minute later. */
#include <fcntl.h>
#include <linux/uinput.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

static double at(clockid_t c) { struct timespec t; clock_gettime(c, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void lid(int fd, int closed) {
    struct input_event e[2] = {{.type = EV_SW, .code = SW_LID, .value = closed}, {.type = EV_SYN}};
    if (write(fd, e, sizeof e) != sizeof e) perror("lid");
}

int main(void) {
    int fd = open("/dev/uinput", O_WRONLY);
    struct uinput_setup s = {.id = {.bustype = BUS_HOST}};
    strcpy(s.name, "Lid Switch");
    if (fd < 0 || ioctl(fd, UI_SET_EVBIT, EV_SW) || ioctl(fd, UI_SET_SWBIT, SW_LID) || ioctl(fd, UI_DEV_SETUP, &s) || ioctl(fd, UI_DEV_CREATE)) { perror("uinput"); return 1; }
    lid(fd, 1);
    puts("lid: closed"); fflush(stdout);
    /* Everything stood still if a tenth of a second took three. */
    double end = at(CLOCK_BOOTTIME) + 60, last, gap = 0;
    while (gap < 3 && at(CLOCK_BOOTTIME) < end) {
        last = at(CLOCK_BOOTTIME);
        usleep(100000);
        gap = at(CLOCK_BOOTTIME) - last;
    }
    lid(fd, 0);
    printf("lid: opened after %.1f s of sleep\n", gap); fflush(stdout);
    sleep(30);
    return 0;
}
