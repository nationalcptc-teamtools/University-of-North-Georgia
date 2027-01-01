#!/bin/sh

LC_ALL=C
export LC_ALL

probe_root=${CPTC_CHECK_ROOT:-}
case "$probe_root" in
    '') ;;
    /*) probe_root=${probe_root%/} ;;
    *) printf '%s\n' 'CPTC_CHECK_ROOT must be an absolute path' >&2; exit 2 ;;
esac

path() { printf '%s%s' "$probe_root" "$1"; }
say() { printf '%s\n' "$1"; }
high=0
medium=0
info=0
finding() {
    level=$1
    code=$2
    detail=$3
    case "$level" in
        HIGH) high=$((high + 1)) ;;
        REVIEW) medium=$((medium + 1)) ;;
        INFO) info=$((info + 1)) ;;
    esac
    printf '[%s] %s: %s\n' "$level" "$code" "$detail"
}

read_first() {
    value=
    if [ -r "$1" ]; then
        IFS= read -r value < "$1" || :
    fi
    printf '%s' "$value"
}

status_field() {
    field=$1
    file=$(path /proc/self/status)
    [ -r "$file" ] || return
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            "$field":*)
                line=${line#*:}
                while [ "${line# }" != "$line" ]; do line=${line# }; done
                while [ "${line#	}" != "$line" ]; do line=${line#	}; done
                printf '%s' "$line"
                return
                ;;
        esac
    done < "$file"
}

has_cap() {
    [ -n "$cap_eff" ] || return 1
    case "$cap_eff" in *[!0-9a-fA-F]*|'') return 1 ;; esac
    cap_value=$((0x$cap_eff))
    [ $((cap_value & (1 << $1))) -ne 0 ]
}

say 'Container boundary check (read-only)'
say 'A finding is a lead; this script does not exercise an escape.'

if [ -f "$(path /.dockerenv)" ]; then
    finding INFO container-marker '/.dockerenv is present'
elif [ -f "$(path /run/.containerenv)" ]; then
    finding INFO container-marker '/run/.containerenv is present'
fi

uid_line=$(status_field Uid)
if [ -n "$uid_line" ]; then
    set -- $uid_line
    finding INFO process-uid "real=$1 effective=${2:-unknown}"
else
    finding INFO process-uid '/proc/self/status is unavailable'
fi

pid1=$(read_first "$(path /proc/1/comm)")
[ -n "$pid1" ] && finding INFO pid-one "process=$pid1 (identity alone does not prove host PID access)"
nspid=$(status_field NSpid)
if [ -n "$nspid" ]; then
    set -- $nspid
    if [ "$#" -gt 1 ]; then
        finding REVIEW outer-pid-levels "NSpid lists $# PID levels; inspect the mounted procfs and PID namespace"
    fi
fi

uid_map=$(read_first "$(path /proc/self/uid_map)")
if [ -n "$uid_map" ]; then
    set -- $uid_map
    case "${1:-}:${2:-}:${3:-}" in
        0:0:4294967295) finding INFO user-namespace 'UID 0 is mapped directly; other isolation still applies' ;;
        *) finding INFO user-namespace "UID mapping: $uid_map" ;;
    esac
fi

cap_eff=$(status_field CapEff)
[ -n "$cap_eff" ] && finding INFO capabilities "effective=0x$cap_eff"
seccomp=$(status_field Seccomp)
nnp=$(status_field NoNewPrivs)
[ -n "$seccomp" ] && finding INFO seccomp "mode=$seccomp (0=disabled, 2=filter)"
[ -n "$nnp" ] && finding INFO no-new-privileges "value=$nnp"
lsm=$(read_first "$(path /proc/self/attr/current)")
[ -n "$lsm" ] && finding INFO security-profile "$lsm"
if [ -n "${DOCKER_HOST:-}" ]; then
    finding REVIEW docker-host-env 'DOCKER_HOST is set; endpoint value suppressed to avoid exposing credentials'
fi

if has_cap 21; then
    finding REVIEW cap-sys-admin 'CAP_SYS_ADMIN is effective; inspect mounts, cgroups, and namespace access below'
fi
if has_cap 16; then
    finding REVIEW cap-sys-module 'CAP_SYS_MODULE is effective; host impact depends on namespace and kernel controls'
fi
if has_cap 19; then
    finding REVIEW cap-sys-ptrace 'CAP_SYS_PTRACE is effective; check whether host processes are visible'
fi
if has_cap 27; then
    finding INFO cap-mknod 'CAP_MKNOD is effective; device access still depends on device policy'
fi
if has_cap 21 && [ "$seccomp" = 0 ]; then
    finding REVIEW privileged-like 'CAP_SYS_ADMIN with seccomp disabled resembles a broad privilege profile; confirm runtime configuration'
fi

for socket in \
    /var/run/docker.sock /run/docker.sock \
    /run/containerd/containerd.sock /var/run/containerd/containerd.sock \
    /run/crio/crio.sock /var/run/crio/crio.sock \
    /run/podman/podman.sock /var/run/podman/podman.sock
do
    case "$socket" in
        /var/run/*)
            alternate=/run/${socket#/var/run/}
            [ -S "$(path "$alternate")" ] && continue
            ;;
    esac
    full=$(path "$socket")
    [ -S "$full" ] || continue
    case "$socket" in
        */docker.sock) kind='Docker daemon' ;;
        */containerd.sock) kind='containerd' ;;
        */crio.sock) kind='CRI-O' ;;
        *) kind='Podman' ;;
    esac
    if [ -w "$full" ]; then
        finding HIGH runtime-socket "$kind socket appears writable at $socket; access and daemon privilege require confirmation"
    else
        finding INFO runtime-socket "$kind socket exists at $socket but does not appear writable"
    fi
done

for full in "$(path /run/user)"/*/docker.sock; do
    [ -S "$full" ] || continue
    display=${full#"$probe_root"}
    if [ -w "$full" ]; then
        finding REVIEW rootless-docker-socket "writable $display; rootless daemon control is not host-root control"
    else
        finding INFO rootless-docker-socket "$display exists"
    fi
done

for mount in /host /hostfs /rootfs /mnt/host /mnt/root /host-root; do
    full=$(path "$mount")
    if [ -d "$full/etc" ] && [ -d "$full/proc" ]; then
        if [ -w "$full/etc" ]; then
            finding HIGH host-root-path "$mount resembles a writable host root; verify its mount source"
        else
            finding REVIEW host-root-path "$mount resembles a host root but is not writable by this process"
        fi
    fi
done

mountinfo=$(path /proc/self/mountinfo)
if [ -r "$mountinfo" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        set -- $line
        [ "$#" -ge 9 ] || continue
        mount_root=$4
        mount_point=$5
        mount_opts=$6
        while [ "$#" -gt 0 ] && [ "$1" != '-' ]; do shift; done
        [ "$#" -ge 3 ] || continue
        shift
        fs_type=$1
        case "$fs_type" in
            proc|sysfs|tmpfs|devtmpfs|devpts|cgroup|cgroup2|overlay|nsfs|mqueue|shm|hugetlbfs|securityfs|tracefs|debugfs|pstore|binfmt_misc|fusectl|autofs)
                continue ;;
        esac
        case "$mount_point" in
            /) continue ;;
        esac
        case "$mount_root" in
            /|/etc|/root|/home|/var/lib/docker|/var/lib/kubelet|/run|/var/run)
                case ",$mount_opts," in
                    *,rw,*)
                        if [ -w "$(path "$mount_point")" ]; then
                            finding REVIEW host-bind-mount "source-root=$mount_root mounted read-write at $mount_point ($fs_type); identify the source before treating it as host access"
                        fi
                        ;;
                esac
                ;;
        esac
    done < "$mountinfo"
else
    finding INFO mountinfo '/proc/self/mountinfo is unavailable'
fi

for full in \
    "$(path /dev/mem)" "$(path /dev/kmem)" "$(path /dev/kmsg)" \
    "$(path /dev)"/sd[a-z] "$(path /dev)"/vd[a-z] \
    "$(path /dev)"/xvd[a-z] "$(path /dev)"/nvme*n* \
    "$(path /dev)"/dm-* "$(path /dev)"/mapper/*
do
    if { [ -b "$full" ] || [ -c "$full" ]; } && [ -w "$full" ]; then
        device=${full#"$probe_root"}
        finding HIGH writable-device "$device is a writable device node; identify the backing device and device policy"
    fi
done

for full in "$(path /sys/fs/cgroup)"/release_agent "$(path /sys/fs/cgroup)"/*/release_agent; do
    [ -f "$full" ] || continue
    display=${full#"$probe_root"}
    if [ -w "$full" ]; then
        if has_cap 21; then
            finding REVIEW cgroup-v1-release-agent "$display is writable with CAP_SYS_ADMIN; legacy cgroup conditions need verification"
        else
            finding REVIEW cgroup-v1-release-agent "$display is writable; check cgroup version and actual permissions"
        fi
    else
        finding INFO cgroup-v1-release-agent "$display exists but is not writable"
    fi
done

for control in /proc/sys/kernel/core_pattern /proc/sysrq-trigger /sys/kernel/debug; do
    full=$(path "$control")
    if [ -w "$full" ]; then
        finding REVIEW kernel-control "$control appears writable; determine whether it affects the host"
    fi
done

printf 'Summary: high=%s review=%s info=%s\n' "$high" "$medium" "$info"
say 'Confirm daemon identity, mount source, and host namespace before claiming host access.'
