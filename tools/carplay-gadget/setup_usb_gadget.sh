#!/usr/bin/env bash
# Configure Linux USB Gadget (ConfigFS + FunctionFS) for CP08 v1 on Radxa ZERO 3E.
#
# Usage:
#   sudo ./setup_usb_gadget.sh prepare   # Create gadget + mount /dev/ffs-cp08 (do NOT bind UDC yet)
#   sudo ./setup_usb_gadget.sh bind      # Bind UDC after cp08_test_streamer opens ep0
#   sudo ./setup_usb_gadget.sh teardown  # Unbind UDC, unmount FunctionFS, remove ConfigFS gadget
#
# Recommended workflow:
#   sudo ./setup_usb_gadget.sh prepare
#   sudo ./cp08_test_streamer --ffs /dev/ffs-cp08 --bind-udc auto
set -euo pipefail

GADGET_NAME="${CP08_GADGET_NAME:-cp08}"
GADGET_DIR="/sys/kernel/config/usb_gadget/${GADGET_NAME}"
FFS_DIR="${CP08_FFS_DIR:-/dev/ffs-cp08}"

VID="0x1209"
PID="0x0817"
MANUFACTURER="nulz"
PRODUCT="08IT CarPlay USB Streamer (CP08 v1)"
SERIAL="CP08-0001"

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo "error: must run as root" >&2
        exit 1
    fi
}

pick_udc() {
    local udc=""
    for entry in /sys/class/udc/*; do
        if [[ -e "${entry}" ]]; then
            udc="$(basename "${entry}")"
            break
        fi
    done
    if [[ -z "${udc}" ]]; then
        echo "error: no UDC found in /sys/class/udc (check USB OTG device-tree mode = peripheral/otg)" >&2
        exit 1
    fi
    printf '%s\n' "${udc}"
}

cmd_prepare() {
    require_root
    modprobe libcomposite || true
    modprobe usb_f_fs || true

    if [[ ! -d /sys/kernel/config/usb_gadget ]]; then
        mount -t configfs none /sys/kernel/config
    fi

    if [[ -d "${GADGET_DIR}" ]] || mountpoint -q "${FFS_DIR}" 2>/dev/null; then
        echo "info: existing gadget or FunctionFS mount found, cleaning up first"
        cmd_teardown
    fi

    mkdir -p "${GADGET_DIR}"
    cd "${GADGET_DIR}"

    echo "${VID}" > idVendor
    echo "${PID}" > idProduct
    echo 0x0100 > bcdDevice
    echo 0x0200 > bcdUSB
    if [[ -w max_speed ]]; then
        echo "high-speed" > max_speed
    fi
    echo 0x00 > bDeviceClass
    echo 0x00 > bDeviceSubClass
    echo 0x00 > bDeviceProtocol

    mkdir -p strings/0x409
    echo "${SERIAL}" > strings/0x409/serialnumber
    echo "${MANUFACTURER}" > strings/0x409/manufacturer
    echo "${PRODUCT}" > strings/0x409/product

    mkdir -p configs/c.1/strings/0x409
    echo "CP08 High-Speed Bulk" > configs/c.1/strings/0x409/configuration
    echo 100 > configs/c.1/MaxPower
    # Self-powered (bit 6 = 0x40) + bus-powered bit 7 (0x80) = 0xC0 so 08IT does not reject power budget
    echo 0xc0 > configs/c.1/bmAttributes

    mkdir -p functions/ffs.cp08
    ln -s functions/ffs.cp08 configs/c.1/

    mkdir -p "${FFS_DIR}"
    if ! mountpoint -q "${FFS_DIR}"; then
        mount -t functionfs cp08 "${FFS_DIR}"
    fi

    echo "ready: FunctionFS mounted at ${FFS_DIR} (VID=${VID} PID=${PID})"
    echo "next:  sudo ./cp08_test_streamer --ffs ${FFS_DIR} --bind-udc auto"
}

cmd_bind() {
    require_root
    if [[ ! -d "${GADGET_DIR}" ]]; then
        echo "error: gadget not prepared; run '$0 prepare' first" >&2
        exit 1
    fi
    local udc
    udc="${1:-$(pick_udc)}"
    echo "${udc}" > "${GADGET_DIR}/UDC"
    echo "bound: ${GADGET_NAME} -> ${udc}"
}

cmd_teardown() {
    require_root
    cd /
    if [[ -d "${GADGET_DIR}" && -f "${GADGET_DIR}/UDC" ]]; then
        echo "" > "${GADGET_DIR}/UDC" 2>/dev/null || true
    fi
    # Unmount FunctionFS BEFORE removing functions/ffs.cp08, otherwise Linux
    # ConfigFS returns EBUSY on rmdir(functions/ffs.cp08).
    if mountpoint -q "${FFS_DIR}" 2>/dev/null; then
        if ! umount "${FFS_DIR}"; then
            echo "error: ${FFS_DIR} is still busy (stop cp08-streamer.service or any process holding ep0/ep1/ep2 first)" >&2
            return 1
        fi
    fi
    if [[ -d "${GADGET_DIR}" ]]; then
        rm -f "${GADGET_DIR}/configs/c.1/ffs.cp08" 2>/dev/null || true
        rmdir "${GADGET_DIR}/configs/c.1/strings/0x409" 2>/dev/null || true
        rmdir "${GADGET_DIR}/configs/c.1" 2>/dev/null || true
        rmdir "${GADGET_DIR}/functions/ffs.cp08" 2>/dev/null || true
        rmdir "${GADGET_DIR}/strings/0x409" 2>/dev/null || true
        if ! rmdir "${GADGET_DIR}"; then
            echo "error: failed to remove ${GADGET_DIR} (gadget still busy)" >&2
            return 1
        fi
    fi
    echo "teardown complete"
}

case "${1:-prepare}" in
    prepare)  cmd_prepare ;;
    bind)     cmd_bind "${2:-}" ;;
    teardown) cmd_teardown ;;
    *)
        echo "usage: $0 {prepare|bind [udc]|teardown}" >&2
        exit 2
        ;;
esac
