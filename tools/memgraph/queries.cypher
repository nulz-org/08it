// Complete current program inventory.
MATCH (p:Program {id:'x2j-app-x2j92044'})
OPTIONAL MATCH (p)-[:CONTAINS]->(f:Func)
OPTIONAL MATCH (p)-[:DECLARES]->(e:Entity)
RETURN p.id, p.sha256, p.projection_sha256,
       count(DISTINCT f) AS functions,
       count(DISTINCT e) AS entities;

// MFD availability inputs and reviewed gates.
MATCH path=(config:Entity {program_id:'x2j-app-x2j92044', kind:'ConfigValue'})
  -[:GATES]->
  (feature:Entity {kind:'Feature', key:'mfd-runtime'})
RETURN config.key, config.numeric_value,
       relationships(path)[0].semantics AS condition;

// CNFTBL validation, transform, and SYS_CNF table pipeline feeding VehicleType and HevType.
MATCH (src:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:SELECTS|PROCESSES|DECODES|USES|DISPATCHES|UPDATES|STORES|READS|SUPPLIES|GATES]->
  (dst:SemanticNode)
WHERE src.addr IN [
  '08d7e99e', '08d7ee04', '08d7ee30', '082c5a74', '082bccf8',
  '082bcd14', '082bcdec', '082c031c', '082c5824', '082c5330'
]
   OR src.key IN ['sys-cnf-default-table', 'sys-cnf-config-table']
RETURN src.node_key AS source_key, src.name AS source_name,
       type(r) AS relation, dst.node_key AS target_key,
       dst.name AS target_name, r.claim_id
ORDER BY source_key, relation, target_key;

// UI string localization and codec dispatch stack (Option A runtime invariants).
MATCH (fn:Func {program_id:'x2j-app-x2j92044'})
  -[r:INITIALIZES|UPDATES|READS|PROCESSES]->(target:Entity)
WHERE target.key IN ['ui-string-localization', 'active-ui-language']
RETURN fn.addr AS func_addr, fn.name AS func_name, type(r) AS relation,
       target.kind AS target_kind, target.key AS target_key,
       fn.contract, r.claim_id
ORDER BY func_addr, target_key;

// SRAM schema reset boundaries, HVAC VehicleType 0x6141/0x6142 checks, MGR_BT NaviType_Const gate, and DVD record-0 init.
MATCH (src:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:USES|PROCESSES|DISPATCHES|UPDATES|READS|GATES|REGISTERS]->(dst:SemanticNode)
WHERE src.addr IN [
  '0820b190', '0820b53c', '0820b5a0',
  '08c7db70', '08c7e1b8', '08c76858',
  '091d6ce8', '082dc8e8', '082dc7f4'
]
   OR src.key = 'navi-type-const'
RETURN src.node_key AS source_key, src.name AS source_name,
       type(r) AS relation, dst.node_key AS target_key,
       dst.name AS target_name, r.claim_id
ORDER BY source_key, relation, target_key;

// IOM_Stg device table (HDD devNo 1..4, DVD 6, USB 7 -> /x) and detailed TLOG vs ordinary LapTime bindings.
MATCH (src:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:INITIALIZES|READS|UPDATES|SUPPLIES|GATES]->(dst:Entity)
WHERE dst.key IN ['iom-stg-device-table', 'tlog-usb-storage', 'lap-time-hdd-storage']
RETURN src.node_key AS source_key, src.name AS source_name,
       type(r) AS relation, dst.key AS target_key,
       dst.path AS target_path, r.claim_id
ORDER BY target_key, source_key;

// SCPU command 0x64 diagnostic status (0x33/0x34/0x35), HMI widget status flags, gauge scale/unit tables, gear RCL icons, and G-force pointer slots.
MATCH (src:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:USES|UPDATES|PROCESSES|READS|DISPATCHES|SUPPLIES]->(dst:SemanticNode)
WHERE dst.key IN [
  'scpu-diag-status-protocol', 'mfd-gauge-scale-unit-tables',
  'mfd-widget-status-flags', 'mfd-gforce-pointer-slots', 'mfd-gear-rcl-icons'
]
RETURN src.node_key AS source_key, src.name AS source_name,
       type(r) AS relation, dst.node_key AS target_key,
       dst.name AS target_name, r.claim_id
ORDER BY target_key, source_key;

// MGR_CAN 63-handle occupancy, OSM_prom 9-block NOR Flash and SYS_CNF_write persistence, EcoScore 0x01a011d3, speed-pulse filter, and VehicleType label formatter.
MATCH (src:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:INITIALIZES|UPDATES|USES|READS|PERSISTS|PROCESSES|DISPATCHES|GATES|SUPPLIES]->(dst:SemanticNode)
WHERE dst.key IN [
  'mgr-can-handle-table', 'osm-prom-flash-layout',
  'info-ecoscore-sheet', 'iom-speed-pulse-filter', 'vehicle-type-label-table'
]
RETURN src.node_key AS source_key, src.name AS source_name,
       type(r) AS relation, dst.node_key AS target_key,
       dst.name AS target_name, r.claim_id
ORDER BY target_key, source_key;

// All compiled MFD CAN registrations.
MATCH (init:Func {program_id:'x2j-app-x2j92044', addr:'09208148'})
  -[r:REGISTERS]->(frame:Entity {kind:'CanFrame'})
RETURN frame.numeric_value AS can_id, frame.name, frame.semantics,
       r.claim_id
ORDER BY can_id;

// End-to-end MFD CAN pipeline from frame getters through 44 decoded signals to HMI/Getval metrics.
MATCH (getter:Func {program_id:'x2j-app-x2j92044'})
  -[:DECODES]->(frame:Entity {kind:'CanFrame'})
MATCH (getter)-[:DECODES]->(sig:Entity {kind:'CanSignal'})
WHERE sig.numeric_value = frame.numeric_value
OPTIONAL MATCH (sig)-[:SUPPLIES]->(metric:Entity {kind:'MfdMetric'})
RETURN frame.numeric_value AS can_id, getter.addr AS getter_addr,
       getter.name AS getter_name, sig.key AS signal_key, sig.name AS signal_name,
       collect(DISTINCT metric.key) AS target_metrics
ORDER BY can_id, signal_key;

// Composite HMI metrics (gear position and three-frame fuel remainder) with their packers and input signals.
MATCH (packer:Func {program_id:'x2j-app-x2j92044'})
  -[:PROCESSES]->(metric:Entity {kind:'MfdMetric'})
WHERE metric.key IN ['metric-gear-position', 'metric-fuel-remainder']
MATCH (sig:Entity {kind:'CanSignal'})-[:SUPPLIES]->(metric)
RETURN metric.key AS metric_key, metric.numeric_value AS hmi_content_id,
       packer.addr AS packer_addr, packer.name AS packer_name,
       collect(DISTINCT [sig.numeric_value, sig.name]) AS input_signals
ORDER BY metric_key;

// Update completion through SYS_Load, persistent BOOT marker, SYS_ctrl, and SH-4 P2 restart handoff.
MATCH (src:Func {program_id:'x2j-app-x2j92044'})
  -[r:DISPATCHES|INITIALIZES|PROCESSES|PERSISTS|USES]->(dst:SemanticNode)
WHERE src.addr IN [
  '082de23c', '082d3534', '082d3760', '082d3788', '0848b1fc',
  '082be0e4', '082ca538', '082cc124', '082cbd98', '082ca880',
  '0820bd1c', '080037a0', '080047e0'
]
RETURN src.addr, src.name, type(r) AS relation, dst.node_key, dst.name,
       r.semantics, r.claim_id
ORDER BY src.addr, relation, dst.node_key;

// Nismo and detailed LapLog state relationships.
MATCH path=(nismo:Entity {
  program_id:'x2j-app-x2j92044', kind:'Feature', key:'nismo-mode'
})-[*1..3]->(target:Entity)
RETURN [node IN nodes(path) | node.name] AS nodes,
       [rel IN relationships(path) | type(rel)] AS relationships;

// PLD logical selectors, constructors, and component paths.
MATCH (source:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:SELECTS|PROCESSES]->(component:Entity {kind:'UpdateComponent'})
RETURN source.node_key, type(r), component.key,
       component.numeric_value AS selector, component.path
ORDER BY component.numeric_value, source.node_key;

// Dedicated DVD and Bluetooth package triggers and owners outside the PLD descriptor schedule.
MATCH (source:SemanticNode {program_id:'x2j-app-x2j92044'})
  -[r:SELECTS|PROCESSES|UPDATES|REGISTERS|DISPATCHES]->
  (component:Entity {kind:'UpdateComponent'})
WHERE component.key IN ['dvd-mechanism', 'bluetooth-firmware']
RETURN source.node_key, source.name, type(r), component.key,
       component.path, r.claim_id
ORDER BY component.key, type(r), source.node_key;

// Dedicated peripheral completion handoff to the PLD execution task.
MATCH (completion:Func {
  program_id:'x2j-app-x2j92044', addr:'082d1078'
})-[r:DISPATCHES]->(task:Entity {kind:'UpdateTask', key:'pld-exe'})
RETURN completion.addr, completion.name, type(r), task.name,
       r.semantics, r.claim_id;

// Cross-family mode selection, distinct family sources, and prepared staging tree.
MATCH (selector:Func {
  program_id:'x2j-app-x2j92044', addr:'082ddf5c'
})-[:READS]->(family:Entity {kind:'ConfigValue'})
WHERE family.key IN ['candidate-bot-family', 'installed-bot-family']
MATCH (builder:Func {
  program_id:'x2j-app-x2j92044', addr:'082dcd78'
})-[:READS]->(family)
MATCH (preparer:Func {
  program_id:'x2j-app-x2j92044', addr:'082dba04'
})-[:CREATES]->(tree:Entity {
  kind:'StoragePath', key:'candidate-family-system-tree'
})
MATCH (creator:Func {
  program_id:'x2j-app-x2j92044', addr:'082e13a0'
})-[:CREATES]->(tree)
RETURN selector.name, family.key, family.name, builder.name, preparer.name,
       creator.name, tree.path, tree.semantics
ORDER BY family.key;

// X2J wrapper sources mapped into candidate-family APP, DSP, and XTP staging paths.
MATCH (source:Func {
  program_id:'x2j-app-x2j92044', addr:'082dc948'
})-[selection:SELECTS]->(component:Entity {kind:'UpdateComponent'})
WHERE component.key IN ['app-image', 'dsp-image', 'xtp-image']
MATCH (entry:Func {
  program_id:'x2j-app-x2j92044', addr:'082de528'
})-[:PROCESSES]->(component)
MATCH (task:Entity {
  program_id:'x2j-app-x2j92044', kind:'UpdateTask', key:'pld-exe'
})-[:PROCESSES]->(component)
MATCH (copy:Func {
  program_id:'x2j-app-x2j92044', addr:'082e0028'
})-[:UPDATES]->(tree:Entity {
  kind:'StoragePath', key:'candidate-family-system-tree'
})
RETURN component.numeric_value AS component_id, component.key,
       component.semantics AS source_selection,
       component.path AS destination_path,
       selection.claim_id, entry.name, task.name, copy.name, tree.path
ORDER BY component_id;

// SKIN, BOT, and SPLASH source selection and component-specific processing.
MATCH (source:Func {
  program_id:'x2j-app-x2j92044', addr:'082dc948'
})-[selection:SELECTS]->(component:Entity {kind:'UpdateComponent'})
WHERE component.key IN ['skin-tree', 'boot-image', 'splash-image']
MATCH (entry:Func {
  program_id:'x2j-app-x2j92044', addr:'082de528'
})-[:PROCESSES]->(component)
MATCH (task:Entity {
  program_id:'x2j-app-x2j92044', kind:'UpdateTask', key:'pld-exe'
})-[:PROCESSES]->(component)
OPTIONAL MATCH (handler:Func {program_id:'x2j-app-x2j92044'})
  -[effect:PROCESSES]->(component)
WHERE handler.addr IN [
  '082e28bc', '082e2938', '082e2ab0', '082ded2c', '082deeac',
  '082e7050', '082e721c'
]
RETURN component.numeric_value AS component_id, component.key,
       component.path AS source_or_destination_path,
       selection.claim_id, entry.name, task.name,
       collect(DISTINCT {handler: handler.name, effect: type(effect)}) AS handlers
ORDER BY component_id;

// Candidate-family SKIN/BOT writes and installed-family SPLASH read.
MATCH (handler:Func {program_id:'x2j-app-x2j92044'})
  -[effect:READS|UPDATES]->(tree:Entity {kind:'StoragePath'})
WHERE handler.addr IN ['082e29a4', '082e2ab0', '082ded2c', '082e7050']
RETURN handler.addr, handler.name, type(effect), tree.key, tree.path,
       effect.semantics, effect.claim_id
ORDER BY tree.key, handler.addr;

// Startup consumer for running-family BOOT and SPLASH staging after APP restart.
MATCH (dispatcher:Func {
  program_id:'x2j-app-x2j92044', addr:'082d5d04'
})-[dispatch:DISPATCHES]->(stage:Entity {
  kind:'UpdateStage', key:'startup-boot-splash-flash'
})
MATCH (handler:Func {
  program_id:'x2j-app-x2j92044', addr:'082d71b0'
})-[effect:READS|PROCESSES]->(target:Entity)
WHERE (target.kind = 'StoragePath' AND target.key IN [
         'running-family-boot-flash-stage',
         'running-family-splash-flash-stage'
       ])
   OR (target.kind = 'UpdateComponent' AND target.key IN [
         'boot-image', 'splash-image'
       ])
RETURN dispatcher.name, dispatch.semantics, stage.name, handler.name,
       collect(DISTINCT {
         relationship: type(effect), target_kind: target.kind,
         target_key: target.key,
         path: CASE WHEN target.kind = 'StoragePath' THEN target.path ELSE null END
       }) AS effects;

// Exact European payload identities and the APP package roles they can supply.
MATCH (payload:Entity {
  program_id:'x2j-app-x2j92044', kind:'PackagePath'
})-[r:SUPPLIES]->(component:Entity {kind:'UpdateComponent'})
MATCH (claim:Claim {
  program_id:'x2j-app-x2j92044', id:r.claim_id
})-[:RESTS_ON*1..]->(image:EvidenceAnchor {kind:'image'})
RETURN payload.name, payload.path, component.key,
       image.value AS exact_image
ORDER BY component.key;

// Startup gates of the family-bound BOOT and SPLASH flash stage with their
// establishing functions.
MATCH (gate:Entity {program_id:'x2j-app-x2j92044', kind:'State'})
  -[g:GATES]->(stage:Entity {kind:'UpdateStage', key:'startup-boot-splash-flash'})
MATCH (source:Func {program_id:'x2j-app-x2j92044'})
  -[w:DECODES|STORES|PERSISTS|INITIALIZES|READS]->(gate)
RETURN gate.key AS gate, gate.numeric_value AS required_value, g.semantics,
       collect(DISTINCT [type(w), source.addr, source.name]) AS establishing_functions
ORDER BY gate;

// Compiled writers of the persistent startup predicate and their reachability
// contract.
MATCH (writer:Func {program_id:'x2j-app-x2j92044'})
  -[:PERSISTS]->(gate:Entity {kind:'State', key:'startup-runtime-predicate'})
MATCH (claim:Claim {program_id:'x2j-app-x2j92044', id:'func/' + writer.addr + '/contract'})
  -[:RESTS_ON*1..]->(basis:EvidenceAnchor {kind:'region'})
RETURN writer.addr, writer.name, writer.contract, basis.value AS region;

// Provenance for one reviewed relationship.
MATCH (claim:Claim {
  program_id:'x2j-app-x2j92044',
  id:'rel/register-can-0x59a/semantics'
})-[:RESTS_ON*1..]->(basis)
RETURN claim.id, labels(basis), basis.id, basis.kind, basis.value,
       basis.confidence, basis.effective_confidence;

// Bounded structural callers of a reviewed function.
MATCH path=(caller:Func {program_id:'x2j-app-x2j92044'})
  -[:CALLS*1..4]->
  (target:Func {program_id:'x2j-app-x2j92044', addr:'09208148'})
RETURN length(path) AS depth, caller.addr, caller.name
ORDER BY depth, caller.addr;

// Loader service console device binding and its compiled line settings.
MATCH (setup:Func {program_id:'x2e-bot-x2ed0001', addr:'000116c0'})
  -[binding:INITIALIZES|SELECTS]->(target:Entity)
RETURN setup.addr, setup.name, type(binding) AS relation, target.kind,
       target.key, target.path, target.numeric_value, binding.semantics
ORDER BY relation, target.key;

// Console memory transport handlers and their sticky state.
MATCH (handler:Func {program_id:'x2e-bot-x2ed0001'})
  -[:PROCESSES]->(:Entity {kind:'Feature', key:'console-memory-transport'})
OPTIONAL MATCH (handler)-[:PERSISTS]->(state:Entity {kind:'State'})
RETURN handler.addr AS handler_addr, handler.name, handler.contract,
       collect(DISTINCT state.key) AS sticky_state
ORDER BY handler_addr;

// Console names bound to the reviewed loader handlers.
MATCH (:Entity {program_id:'x2e-bot-x2ed0001', kind:'Feature',
                key:'loader-service-console'})
  -[record:REGISTERS]->(handler:Func)
RETURN handler.addr, handler.name, record.semantics
ORDER BY handler.addr;

// Reviewed access to the PROM parameter area.
MATCH (reader:Func {program_id:'x2e-bot-x2ed0001'})
  -[access:READS]->(area:Entity {kind:'StoragePath', key:'prom-parameter-area'})
RETURN reader.addr, reader.name, area.path, access.semantics
ORDER BY reader.addr;

// Provenance for one reviewed loader relationship.
MATCH (claim:Claim {
  program_id:'x2e-bot-x2ed0001',
  id:'rel/console-bit-rate-selection/semantics'
})-[:RESTS_ON*1..]->(basis)
RETURN claim.id, labels(basis), basis.id, basis.kind, basis.value,
       basis.confidence, basis.effective_confidence;

// Nismo/LapLog status word (0x05f0), OBJ_DriveInfo enums, USB UI, HDLMFD_File errors, and MTRINFO.dat persistence.
MATCH (src {program_id:'x2j-app-x2j92044'})-[rel]->(dst:Entity {program_id:'x2j-app-x2j92044'})
WHERE dst.key IN ['hdlmfd-status-word', 'obj-driveinfo-enums', 'mtrinfo-hdd-storage', 'laplog-usb-status-ui', 'hdlmfd-file-error-table']
RETURN dst.key AS target, type(rel) AS relation, coalesce(src.addr, src.key) AS source,
       coalesce(src.name, '') AS source_name, rel.semantics
ORDER BY target, relation, source;

// Embedded FDL fonts, word-wrap codec gate, tuner band limits, BOT0001 dual-bank flasher, /LOADING.DAT lifecycle, and ECU_PROG staging.
MATCH (src {program_id:'x2j-app-x2j92044'})-[rel]->(dst:Entity {program_id:'x2j-app-x2j92044'})
WHERE dst.key IN [
  'fdl-font-jp-gothic',
  'fdl-font-proportional-latin',
  'word-wrap-codec-gate',
  'acl-radio-band-limits',
  'bot-flash-region-table',
  'loading-dat-lifecycle',
  'ecu-prog-staging'
]
RETURN dst.key AS target, type(rel) AS relation, coalesce(src.addr, src.key) AS source,
       coalesce(src.name, '') AS source_name, rel.semantics
ORDER BY target, relation, source;


// 34. V-CAN Sub-CPU (VCAN_SUB.BIN v19) 31-slot AFCAN0 hardware RX ceiling,
//     IOM_AC HVAC shared RX registration, and Bus-Off/self-test contracts.
MATCH (src)-[rel]->(dst)
WHERE dst.program_id = 'x2j-app-x2j92044'
  AND dst.key IN ['subcpu-afcan0-rx-capacity', 'subcpu-busoff-protocol']
RETURN dst.key AS target, type(rel) AS relation, coalesce(src.addr, src.key) AS source,
       coalesce(src.name, '') AS source_name, rel.semantics
ORDER BY target, relation, source;


// 35. MFD physical/Voice-Menu entry, HDM 30-predicate interrupt matrix,
//     and V36 hardware contracts (BRK polarity, camera, audio/amp).
MATCH (src)-[rel]->(dst)
WHERE dst.program_id = 'x2j-app-x2j92044'
  AND dst.key IN [
    'mfd-physical-switch-entry',
    'hdm-mfd-interrupt-matrix',
    'v36-brk-signal-polarity',
    'v36-camera-audio-config'
  ]
RETURN dst.key AS target, type(rel) AS relation, coalesce(src.addr, src.key) AS source,
       coalesce(src.name, '') AS source_name, rel.semantics
ORDER BY target, relation, source;


// 36. SH-4 cache coherence, SCIF ISR MGR_CAN callback chain, ZZATTRIB exhaustion,
//     and BOT0001 APP-loader integrity across both locked programs.
MATCH (src)-[rel]->(dst)
WHERE dst.key IN [
    'sh4-cache-coherence',
    'scif-isr-can-callback-chain',
    'zzattrib-bytes2to7-unused',
    'bot-app-loader-integrity'
  ]
RETURN dst.program_id AS program, dst.key AS target, type(rel) AS relation,
       coalesce(src.addr, src.key) AS source, coalesce(src.name, '') AS source_name,
       rel.semantics
ORDER BY program, target, relation, source;

// 37. USB CDC-ACM descriptors/hotswap, production 0xb80f0022 console strap gate, and 33-slot Input Value lifetime across APP and BOT
MATCH (src)-[rel]->(dst:Entity)
WHERE dst.key IN [
    'usb-cdc-acm-console',
    'production-console-strap-gate',
    'hmi-input-value-table-lifetime',
    'bot-production-serial-strap-gate'
  ]
RETURN dst.program_id AS program, dst.key AS target, type(rel) AS relation,
       coalesce(src.addr, src.key) AS source, coalesce(src.name, '') AS source_name,
       rel.semantics
ORDER BY program, target, relation, source;

// 38. Bench USB CDC NOR/PROM dumper, LANG/VOICE JP-only contract, Option A Compact, and 14-byte PLD USB patch
MATCH (src)-[rel]->(dst:Entity)
WHERE dst.program_id = 'x2j-app-x2j92044'
  AND dst.key IN [
    'bench-usb-cdc-flash-dumper',
    'lang-voice-x2j-incompatibility',
    'option-a-compact-localization',
    'pld-usb-object5-surgical-patch'
  ]
RETURN dst.key AS target, type(rel) AS relation,
       coalesce(src.addr, src.key) AS source, coalesce(src.name, '') AS source_name,
       rel.semantics
ORDER BY target, relation, source;

// 39. MFD binary storage contracts (MTRINFO.dat, TIME, TLOG) and extensibility / runtime config storage bounds
MATCH (src)-[rel]->(dst:Entity)
WHERE dst.program_id = 'x2j-app-x2j92044'
  AND dst.key IN [
    'mtrinfo-hdd-storage',
    'lap-time-hdd-storage',
    'tlog-usb-storage',
    'mfd-extensibility-and-config-bounds'
  ]
RETURN dst.key AS target, type(rel) AS relation,
       coalesce(src.addr, src.key) AS source, coalesce(src.name, '') AS source_name,
       rel.semantics
ORDER BY target, relation, source;

// 40. MFD custom canvas/touch UI & extensibility cluster
MATCH (src)-[rel]->(dst:Entity)
WHERE dst.program_id = 'x2j-app-x2j92044'
  AND dst.key IN [
    'mfd-custom-canvas-and-touch-ui',
    'mfd-code-extensibility-cluster'
  ]
RETURN dst.key AS target, type(rel) AS relation,
       coalesce(src.addr, src.key) AS source, coalesce(src.name, '') AS source_name,
       rel.semantics
ORDER BY target, relation, source;
