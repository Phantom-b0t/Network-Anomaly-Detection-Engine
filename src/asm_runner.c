#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    uint32_t packets;
    uint32_t bytes;
    uint32_t tcp;
    uint32_t udp;
    uint32_t icmp;
    uint32_t syn;
    uint32_t unique_ports;
} TrafficWindow;

extern uint32_t analyze_window(TrafficWindow *traffic);

int main(int argc, char *argv[]) {

    if (argc != 8) {
        printf("Usage: engine packets bytes tcp udp icmp syn unique_ports\n");
        return 1;
    }

    TrafficWindow t;

    t.packets      = (uint32_t)strtoul(argv[1], NULL, 10);
    t.bytes        = (uint32_t)strtoul(argv[2], NULL, 10);
    t.tcp          = (uint32_t)strtoul(argv[3], NULL, 10);
    t.udp          = (uint32_t)strtoul(argv[4], NULL, 10);
    t.icmp         = (uint32_t)strtoul(argv[5], NULL, 10);
    t.syn          = (uint32_t)strtoul(argv[6], NULL, 10);
    t.unique_ports = (uint32_t)strtoul(argv[7], NULL, 10);

    uint32_t result = analyze_window(&t);

    printf("%u\n", result);

    return 0;
}