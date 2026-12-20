//! Project Treble / GSI iKernel Studio (iOS 27.3 `24C69`): probe hardware & partitions (ADB or
//! Fastboot/Fastbootd), stage the iKernel 27.3 payload, build a redistributable Apple-free GSI
//! image (no Gunyah virtualization), flash via Fastboot/Fastbootd or safe slot `_b` ADB install,
//! and run the live iKernel standalone launcher.

use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{ButtonVariant, Switch};
use rune_theme_opencode::icons as ic;

use crate::commands;
use crate::device::DevicePlatform;
use crate::ui::pal::{Pal, UI, kit};
use crate::ui::widgets::{
    actions, bar, btn, btn_if, crumbs, field, labeled, mode_badge, section, setup_card, state_badge,
};
use crate::ui::{BuildTarget, Studio, Tab};

pub fn page(s: &Studio, p: &Pal) -> El {
    let end = s.active_device().map(|d| mode_badge(p, d.platform));
    let content = col()
        .key("treble-content")
        .w_full()
        .max_w(1056.0)
        .px(24.0)
        .pt(8.0)
        .pb(32.0)
        .gap(28.0)
        .child(live(s, p))
        .child(probe(s, p))
        .child(stage_payload(s, p))
        .child(build_gsi(s, p))
        .child(gsi_flash_and_slots(s, p))
        .child(standalone(s, p))
        .child(table(s, p));
    col()
        .key("treble")
        .w_full()
        .h_full()
        .child(bar("treble-bar", crumbs(p, &["OneiOS", Tab::Treble.title()]), end))
        .child(
            col()
                .key("treble-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(col().w_full().items_center().child(content)),
        )
}

/// Where the phone is now, in one card: Treble Boot (iOS live), Treble Android, Fastboot/Fastbootd,
/// or no Treble phone selected.
fn live(s: &Studio, p: &Pal) -> El {
    let dev = s.active_device().filter(|d| {
        d.platform.is_treble_family()
            || d.platform == DevicePlatform::Fastboot
            || d.platform == DevicePlatform::GenericAndroid
    });
    let Some(d) = dev else {
        return setup_card(
            p,
            "treble-live",
            "No Treble phone selected",
            "Connect any Project Treble Android phone over USB (ADB or Fastboot/Fastbootd) to probe, stage iOS 27.3 iKernel, or flash the GSI.",
        );
    };
    let (title, desc) = match (d.platform, d.xnuhost_running) {
        (DevicePlatform::TrebleBoot, true) => (
            "Treble Boot: iOS 27.3 iKernel is running",
            "Android framework is stopped; iKernel runs directly over vendor Treble HALs with full CPU/RAM/GPU resources.",
        ),
        (DevicePlatform::TrebleBoot, false) => (
            "Treble Boot GSI is up, iKernel is not running",
            "Pull xnuhost.log / treble-init.log to see why it stopped, or stage the 27.3 iKernel root below.",
        ),
        (DevicePlatform::Fastboot, _) => (
            if d.fastboot_userspace { "Userspace fastbootd ready" } else { "Fastboot bootloader ready" },
            "Arm slot writes below to flash oneios-gsi.img or switch active A/B slots directly over Fastboot.",
        ),
        _ => (
            "Android is running on a Treble device",
            "Probe partitions, stage the iOS 27.3 (24C69) iKernel payload, then flash the GSI or start standalone Treble Boot.",
        ),
    };
    let xnu = s.xnuhost_remote();
    let (follow, pull) = (xnu.clone(), xnu);
    let mut badges =
        row().key("treble-live-meta").gap(8.0).center_y().flex_wrap().child(mode_badge(p, d.platform)).child(
            state_badge(p.info, format!("slot {}", if d.active_slot.is_empty() { "-" } else { &d.active_slot })),
        );
    if d.dynamic_partitions == Some(true) {
        badges = badges.child(state_badge(p.info, "dynamic super"));
    }
    if !d.crypto_state.is_empty() {
        badges = badges.child(state_badge(p.info, format!("crypto {}", d.crypto_state)));
    }
    if !d.staged_ikernel_build.is_empty() {
        badges = badges.child(state_badge(p.success, format!("iKernel {}", d.staged_ikernel_build)));
    }
    if !d.ikernel_pids.is_empty() {
        badges = badges.child(state_badge(p.success, format!("ikernel PID {}", d.ikernel_pids)));
    } else if d.xnuhost_running {
        badges = badges.child(state_badge(p.success, format!("xnuhost PID {}", d.xnuhost_pids)));
    } else {
        badges = badges
            .child(state_badge(crate::ui::pal::State { bg: p.layer1, border: p.border, fg: p.faint }, "runtime idle"));
    }
    setup_card(p, "treble-live", title, desc).child(badges).child(actions(
        "treble-live-actions",
        vec![
            btn(p, "tl-probe", "Probe GSI readiness", ButtonVariant::Contrast, Some(&ic::MAGNIFYING_GLASS)).on_press(
                |s: &mut Studio| {
                    let spec = commands::phone_gsi_probe(&s.paths, s.serial().as_deref());
                    s.run_hub(spec)
                },
            ),
            btn(p, "tl-telemetry", "Live telemetry", ButtonVariant::Neutral, Some(&ic::WINDOW_ANALYTICS)).on_press(
                |s: &mut Studio| {
                    let spec = commands::treble_live_telemetry(&s.paths, s.serial().as_deref());
                    s.run_hub(spec)
                },
            ),
            btn(p, "tl-follow", "Follow live xnuhost.log", ButtonVariant::Neutral, Some(&ic::TERMINAL))
                .on_press(move |s: &mut Studio| s.follow_path(follow.clone())),
            btn(p, "tl-pull", "Pull log", ButtonVariant::GhostMuted, Some(&ic::DOWNLOAD))
                .on_press(move |s: &mut Studio| s.pull_remote(pull.clone())),
        ],
    ))
}

fn probe(s: &Studio, p: &Pal) -> El {
    let body = col()
        .w_full()
        .gap(12.0)
        .child(labeled(
            p,
            "l-hw",
            "Output directory (phone hw)",
            field(p, "in-hw", &s.inputs.hw_out, "out/hw-probe", |s: &mut Studio| &mut s.inputs.hw_out),
        ))
        .child(actions(
            "probe-actions",
            vec![
                btn(p, "pr-gsi", "phone gsi probe", ButtonVariant::Contrast, Some(&ic::MAGNIFYING_GLASS)).on_press(
                    |s: &mut Studio| {
                        let spec = commands::phone_gsi_probe(&s.paths, s.serial().as_deref());
                        s.run_hub(spec)
                    },
                ),
                btn(p, "pr-hw", "phone hw", ButtonVariant::Neutral, Some(&ic::MAGNIFYING_GLASS)).on_press(
                    |s: &mut Studio| {
                        let spec = commands::phone_hw_probe(&s.paths, s.serial().as_deref(), &s.inputs.hw_out.text);
                        s.run_hub_res(spec)
                    },
                ),
                btn(p, "pr-bridge", "bridgectl treble", ButtonVariant::GhostMuted, None).on_press(|s: &mut Studio| {
                    let spec = commands::bridgectl_treble_probe(&s.paths, s.serial().as_deref());
                    s.run_hub(spec)
                }),
            ],
        ));
    section(
        p,
        "tr-probe",
        "1. Probe Treble hardware and partitions",
        "Inspects slots, dynamic super partitions, FBE crypto state, AVB vbmeta, GPU class (Adreno/Mali/Xclipse/PowerVR), DRM card, and VINTF HALs (works in ADB and Fastboot).",
        body,
    )
}

fn stage_payload(s: &Studio, p: &Pal) -> El {
    let fields = row()
        .key("stage-fields")
        .w_full()
        .gap(12.0)
        .flex_wrap()
        .child(labeled(
            p,
            "l-gsi-rt",
            "Runtime stage dir",
            field(p, "in-gsi-rt", &s.inputs.gsi_runtime_dir, "out/stage/runtime", |s: &mut Studio| {
                &mut s.inputs.gsi_runtime_dir
            }),
        ))
        .child(labeled(
            p,
            "l-gsi-fw",
            "iOS 27.3 (24C69) firmware dir (optional)",
            field(p, "in-gsi-fw", &s.inputs.gsi_firmware_dir, "inputs/ios-27.3-24C69-iPhone18-2", |s: &mut Studio| {
                &mut s.inputs.gsi_firmware_dir
            }),
        ));
    let body = col().w_full().gap(12.0).child(fields).child(actions(
        "stage-actions",
        vec![
            btn(p, "st-stage", "Stage iKernel 27.3 payload", ButtonVariant::Contrast, Some(&ic::DOWNLOAD)).on_press(
                |s: &mut Studio| {
                    let rt = s.inputs.gsi_runtime_dir.text.clone();
                    let fw = s.inputs.gsi_firmware_dir.text.clone();
                    let fw_opt = (!fw.trim().is_empty()).then_some(fw.as_str());
                    let spec = commands::phone_gsi_stage(&s.paths, s.serial().as_deref(), &rt, fw_opt, None, "24C69");
                    s.run_hub_res(spec)
                },
            ),
            btn(p, "st-rt-only", "Stage runtime only", ButtonVariant::Neutral, None).on_press(|s: &mut Studio| {
                let rt = s.inputs.gsi_runtime_dir.text.clone();
                let spec = commands::phone_gsi_stage(&s.paths, s.serial().as_deref(), &rt, None, None, "24C69");
                s.run_hub_res(spec)
            }),
        ],
    ));
    section(
        p,
        "tr-stage",
        "2. Stage iOS 27.3 (24C69) iKernel runtime & root",
        "Pushes xnuhost, ikernel, ikernel-gpuhost, and Treble bridges with verified runtime.sha256, prepares a direct 24C69 ikernel-root (no Gunyah, no hosted XNU image needed), and sets hw-backend=auto.",
        body,
    )
}

fn build_gsi(s: &Studio, p: &Pal) -> El {
    let fields = row()
        .key("build-gsi-fields")
        .w_full()
        .gap(12.0)
        .flex_wrap()
        .child(labeled(
            p,
            "l-gsi-base",
            "Base Treble GSI image (sparse or raw ext4/EROFS)",
            field(p, "in-gsi-base", &s.inputs.gsi_base_img, "inputs/treble-base-gsi.img", |s: &mut Studio| {
                &mut s.inputs.gsi_base_img
            }),
        ))
        .child(labeled(
            p,
            "l-gsi-out",
            "Output OneiOS iKernel GSI",
            field(
                p,
                "in-gsi-out",
                &s.inputs.gsi_out_img,
                "out/treble/oneios-ikernel-27.3-gsi.img",
                |s: &mut Studio| &mut s.inputs.gsi_out_img,
            ),
        ));
    let body = col().w_full().gap(12.0).child(fields).child(actions(
        "build-gsi-actions",
        vec![btn(p, "bg-img", "Build flashable iKernel GSI", ButtonVariant::Contrast, Some(&ic::CUBE)).on_press(
            |s: &mut Studio| {
                let spec = commands::build_gsi_image(
                    &s.paths,
                    &s.inputs.gsi_base_img.text,
                    &s.inputs.gsi_out_img.text,
                    None,
                    false,
                );
                s.run_build(BuildTarget::TrebleGsi, spec)
            },
        )],
    ));
    section(
        p,
        "tr-build-gsi",
        "3. Build standalone iKernel GSI image (oneios-tool build gsi)",
        "Transforms any base TrebleDroid/AOSP GSI on this host (no root needed): strips Android UI, lmkd, and com.android.virt (no Gunyah), installs FBE-safe iKernel 27.3 Treble init, and outputs a flashable sparse .img.",
        body,
    )
}

fn gsi_flash_and_slots(s: &Studio, p: &Pal) -> El {
    let armed = s.gsi_armed;
    let gsi_btn = |key: &str, label: &str, action: &'static str, variant: ButtonVariant| {
        btn_if(p, key, label.to_owned(), variant, None, armed).on_press(move |s: &mut Studio| {
            if !s.gsi_armed {
                return;
            }
            let spec = commands::treble_gsi(&s.paths, s.serial().as_deref(), action, s.gsi_reboot, None);
            s.run_hub_res(spec)
        })
    };
    let flash_fields = row()
        .key("gsi-flash-fields")
        .w_full()
        .gap(12.0)
        .flex_wrap()
        .child(labeled(
            p,
            "l-gsi-slot",
            "Target slot (b, a, current)",
            field(p, "in-gsi-slot", &s.inputs.gsi_slot, "b", |s: &mut Studio| &mut s.inputs.gsi_slot),
        ))
        .child(labeled(
            p,
            "l-gsi-vb",
            "vbmeta image (optional, for --disable-verity)",
            field(p, "in-gsi-vb", &s.inputs.gsi_vbmeta, "(optional)", |s: &mut Studio| &mut s.inputs.gsi_vbmeta),
        ));
    let switches = row()
        .key("gsi-arm")
        .gap(20.0)
        .center_y()
        .flex_wrap()
        .child(
            Switch::new(armed)
                .label("Arm partition/slot writes")
                .on_toggle(|s: &mut Studio| {
                    s.gsi_armed = !s.gsi_armed;
                    if !s.gsi_armed {
                        s.gsi_reboot = false;
                    }
                })
                .build(kit(p))
                .key("gsi-armed"),
        )
        .child(
            Switch::new(s.gsi_disable_verity)
                .label("Disable AVB verity")
                .on_toggle(|s: &mut Studio| s.gsi_disable_verity = !s.gsi_disable_verity)
                .build(kit(p))
                .key("gsi-verity"),
        )
        .child(
            Switch::new(s.gsi_delete_product)
                .label("Delete product_<slot> (dynamic super)")
                .on_toggle(|s: &mut Studio| s.gsi_delete_product = !s.gsi_delete_product)
                .build(kit(p))
                .key("gsi-del-prod"),
        )
        .child(
            Switch::new(s.gsi_reboot)
                .label("Reboot after")
                .on_toggle(|s: &mut Studio| s.gsi_reboot = !s.gsi_reboot)
                .build(kit(p))
                .key("gsi-reboot"),
        );
    let body = col()
        .w_full()
        .gap(12.0)
        .child(
            text("Slot _a Android stays untouched by default. Fastboot/Fastbootd flashing supports both dynamic super partitions and legacy static A/B slots; slot _b stays unmarked until you run Mark boot good.")
                .font(UI)
                .color(p.warning.fg)
                .wrap(),
        )
        .child(flash_fields)
        .child(switches)
        .child(actions(
            "gsi-actions",
            vec![
                btn_if(p, "gsi-flash", "Flash GSI (Fastboot/Fastbootd)", ButtonVariant::Contrast, Some(&ic::ARROW_RIGHT), armed)
                    .on_press(|s: &mut Studio| {
                        if !s.gsi_armed {
                            return;
                        }
                        let img = s.inputs.gsi_out_img.text.clone();
                        let slot = s.inputs.gsi_slot.text.clone();
                        let vb = s.inputs.gsi_vbmeta.text.clone();
                        let vb_opt = (!vb.trim().is_empty()).then_some(vb.as_str());
                        let spec = commands::phone_gsi_flash(
                            &s.paths,
                            s.serial().as_deref(),
                            &img,
                            &slot,
                            vb_opt,
                            s.gsi_disable_verity,
                            s.gsi_delete_product,
                            s.gsi_reboot,
                        );
                        s.run_hub_res(spec)
                    }),
                gsi_btn("gsi-install", "Install to slot _b (ADB)", "install-slot-b", ButtonVariant::Neutral),
                gsi_btn("gsi-ios", "Switch to iOS (_b)", "switch-ios", ButtonVariant::Neutral),
                gsi_btn("gsi-android", "Switch to Android (_a)", "switch-android", ButtonVariant::Warning),
                gsi_btn("gsi-good", "Mark boot good", "mark-good", ButtonVariant::GhostMuted),
            ],
        ))
        .child(
            row()
                .key("gsi-export")
                .w_full()
                .gap(8.0)
                .items_end()
                .flex_wrap()
                .child(labeled(
                    p,
                    "l-exp",
                    "export-img output (read-only pull of system_b)",
                    field(p, "in-exp", &s.inputs.export_img, "out/treble/oneios-gsi.img", |s: &mut Studio| {
                        &mut s.inputs.export_img
                    }),
                ))
                .child(btn(p, "gsi-exp", "Export image", ButtonVariant::GhostMuted, Some(&ic::DOWNLOAD)).on_press(
                    |s: &mut Studio| {
                        let out = s.inputs.export_img.text.clone();
                        let spec = commands::treble_gsi(&s.paths, s.serial().as_deref(), "export-img", false, Some(&out));
                        s.run_hub_res(spec)
                    },
                )),
        );
    section(
        p,
        "tr-gsi",
        "4. Flash GSI & manage A/B slots (oneios-tool phone gsi)",
        "Flash the built iKernel GSI over Fastboot/Fastbootd, install in-place to slot _b over ADB, or switch cleanly between Android and iOS.",
        body,
    )
}

fn standalone(s: &Studio, p: &Pal) -> El {
    let fields = row()
        .key("sa-fields")
        .w_full()
        .gap(12.0)
        .flex_wrap()
        .child(labeled(
            p,
            "l-cpus",
            "CPUs (optional, hosted XNU only)",
            field(p, "in-cpus", &s.inputs.cpus, "auto (all CPUs)", |s: &mut Studio| &mut s.inputs.cpus),
        ))
        .child(labeled(
            p,
            "l-ram",
            "RAM (optional, hosted XNU only)",
            field(p, "in-ram", &s.inputs.ram, "auto (uncapped in iKernel)", |s: &mut Studio| &mut s.inputs.ram),
        ));
    let body = col().w_full().gap(12.0).child(fields).child(actions(
        "sa-actions",
        vec![
            btn(p, "sa-start", "Start iKernel (Treble Boot)", ButtonVariant::Contrast, Some(&ic::ARROW_RIGHT))
                .on_press(|s: &mut Studio| {
                    let (cpus, ram) = (s.inputs.cpus.text.clone(), s.inputs.ram.text.clone());
                    let spec = commands::treble_standalone(
                        &s.paths,
                        s.serial().as_deref(),
                        "start",
                        Some(&cpus),
                        Some(&ram),
                        None,
                    );
                    s.run_hub_res(spec)
                }),
            btn(p, "sa-stop", "Stop and restore Android", ButtonVariant::Warning, Some(&ic::ARROW_LEFT)).on_press(
                |s: &mut Studio| {
                    let spec = commands::treble_standalone(&s.paths, s.serial().as_deref(), "stop", None, None, None);
                    s.run_hub_res(spec)
                },
            ),
            btn(p, "sa-status", "Status", ButtonVariant::GhostMuted, None).on_press(|s: &mut Studio| {
                let spec = commands::treble_standalone(&s.paths, s.serial().as_deref(), "status", None, None, None);
                s.run_hub_res(spec)
            }),
        ],
    ));
    section(
        p,
        "tr-standalone",
        "5. Live standalone Treble launcher (no flashing)",
        "Stops Android and its HWC composer over ADB and boots iKernel 27.3 directly on DRM/KMS with Treble drivers (`oneios-tool phone gsi standalone`). Stop restores Android cleanly.",
        body,
    )
}

fn table(s: &Studio, p: &Pal) -> El {
    let fields = row()
        .key("table-fields")
        .w_full()
        .gap(12.0)
        .flex_wrap()
        .child(labeled(
            p,
            "l-dsc",
            "dyld_shared_cache_arm64e",
            field(p, "in-dsc", &s.inputs.dsc_cache, "out/ios27-cache/...", |s: &mut Studio| &mut s.inputs.dsc_cache),
        ))
        .child(labeled(
            p,
            "l-tbl",
            "Table output",
            field(p, "in-tbl", &s.inputs.table_out, "out/treble/a64-patch-table.bin", |s: &mut Studio| {
                &mut s.inputs.table_out
            }),
        ));
    let body = col().w_full().gap(12.0).child(fields).child(actions(
        "table-actions",
        vec![
            btn(p, "tb-gen", "Build the table", ButtonVariant::Neutral, Some(&ic::CODE)).on_press(|s: &mut Studio| {
                let spec =
                    commands::a64_lower_runtime_table(&s.paths, &s.inputs.dsc_cache.text, &s.inputs.table_out.text);
                s.run_hub_res(spec)
            }),
            btn(p, "tb-stage", "Stage to the phone", ButtonVariant::GhostMuted, Some(&ic::DOWNLOAD)).on_press(
                |s: &mut Studio| {
                    let out = s.inputs.table_out.text.clone();
                    let spec = commands::stage_a64_table(&s.paths, s.serial().as_deref(), &out);
                    s.run_hub_res(spec)
                },
            ),
            btn(p, "tb-self", "a64 selftest", ButtonVariant::GhostMuted, None).on_press(|s: &mut Studio| {
                let spec = commands::a64_selftest(&s.paths);
                s.run_hub(spec)
            }),
        ],
    ));
    section(
        p,
        "tr-table",
        "6. Optional: Non-PAC A64 table (legacy hosted XNU on ARMv8.0-8.2)",
        "Only needed for legacy hosted-XNU boots on non-PAC CPUs (iKernel handles non-PAC emulation directly via isa_compat).",
        body,
    )
}
