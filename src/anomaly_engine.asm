; Network Anomaly Detection Engine
; Windows x64 NASM Assembly
;
; Input: RCX = pointer to TrafficWindow structure
; Return: EAX = anomaly bitmask
;
; Bit 0 (1): Packet volume anomaly
; Bit 1 (2): Byte volume anomaly
; Bit 2 (4): TCP SYN anomaly
; Bit 3 (8): Port scan behavior
;
; Structure offsets:
; 0  = packets
; 4  = bytes
; 8  = TCP packets
; 12 = UDP packets
; 16 = ICMP packets
; 20 = initial TCP SYN packets
; 24 = unique destination ports

section .text
global analyze_window

analyze_window:

    xor eax, eax

    ; Rule 1: Packet volume greater than 1000
    cmp dword [rcx + 0], 1000
    jbe check_bytes
    or eax, 1

check_bytes:

    ; Rule 2: Byte volume greater than 1,000,000
    cmp dword [rcx + 4], 1000000
    jbe check_syn
    or eax, 2

check_syn:

    ; Rule 3: Initial TCP SYN packets greater than 40
    cmp dword [rcx + 20], 40
    jbe check_ports
    or eax, 4

check_ports:

    ; Rule 4: More than 10 unique destination ports
    cmp dword [rcx + 24], 10
    jbe finished
    or eax, 8

finished:

    ret