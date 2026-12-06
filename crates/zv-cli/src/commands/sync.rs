use std::path::Path;

use anyhow::{bail, Result};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;
use zv_core::crypto::decrypt_vault_record;
use zv_core::models::{Folder, RecordScope, SyncConflict, SyncPushChange, VaultItem};

use crate::cli::SyncArgs;
use crate::client::ApiClient;
use crate::commands::{encrypt_folder_row, encrypt_item_row, unlock_vault_key};
use crate::store::LocalStore;

const MAX_PUSH_BATCH_ITEMS: usize = 200;
const MAX_PUSH_BATCH_BYTES: usize = 2 * 1024 * 1024;
const PULL_PAGE_LIMIT: i64 = 500;

async fn push_in_batches(
    client: &ApiClient,
    store: &LocalStore,
    changes: &[SyncPushChange],
) -> Result<(usize, Vec<SyncConflict>)> {
    let mut accepted_count = 0usize;
    let mut conflicts = Vec::new();
    let mut idx = 0usize;

    while idx < changes.len() {
        let start = idx;
        let mut batch_bytes = 0usize;
        while idx < changes.len() && (idx - start) < MAX_PUSH_BATCH_ITEMS {
            let est = 256 + changes[idx].envelope.nonce.len() + changes[idx].envelope.ct.len();
            if idx > start && batch_bytes + est > MAX_PUSH_BATCH_BYTES {
                break;
            }
            batch_bytes += est;
            idx += 1;
        }

        let resp = client.push_sync(store, &changes[start..idx]).await?;
        for acc in &resp.accepted {
            store.mark_record_synced(acc.id, acc.revision, acc.updated_at)?;
            accepted_count += 1;
        }
        conflicts.extend(resp.conflicts);
    }

    Ok((accepted_count, conflicts))
}

/// 执行完整双向增量同步：分片推送本地变更（安全保留冲突副本）+ 分页拉取远端新增修订
pub async fn cmd_sync(
    store: &mut LocalStore,
    data_dir: &Path,
    args: SyncArgs,
    allow_insecure_http: bool,
) -> Result<()> {
    let account = store.require_account()?;
    let client = ApiClient::new(&account.server_url, allow_insecure_http)?;

    let dirty_rows = store.list_dirty_records()?;
    let mut pushed_count = 0_usize;
    let mut conflict_count = 0_usize;

    if !dirty_rows.is_empty() {
        let changes: Vec<SyncPushChange> = dirty_rows
            .iter()
            .map(|r| SyncPushChange {
                id: r.id,
                record_scope: r.record_scope,
                expected_revision: r.base_revision,
                deleted: r.deleted,
                envelope: r.envelope.clone(),
            })
            .collect();

        let (batch_pushed, conflicts) = push_in_batches(&client, store, &changes).await?;
        pushed_count += batch_pushed;

        if !conflicts.is_empty() {
            let (_, vk) = unlock_vault_key(store, data_dir, None)?;
            let mut copy_changes = Vec::new();
            let now = Utc::now();

            for conflict in &conflicts {
                conflict_count += 1;
                if let Some(local_row) = dirty_rows.iter().find(|r| r.id == conflict.id) {
                    match local_row.record_scope {
                        RecordScope::Item => {
                            let mut local_item: VaultItem = decrypt_vault_record(
                                &vk,
                                account.user_id,
                                local_row.id,
                                RecordScope::Item,
                                &local_row.envelope,
                            )?;
                            if local_item.id != local_row.id {
                                bail!(
                                    "冲突记录 {} 明文 item.id ({}) 不一致",
                                    local_row.id,
                                    local_item.id
                                );
                            }
                            local_item.id = Uuid::new_v4();
                            local_item.name = format!(
                                "{} [Conflict {}]",
                                local_item.name,
                                now.format("%Y%m%d-%H%M%S")
                            );
                            local_item.updated_at = now;
                            let copy_row =
                                encrypt_item_row(&account, &vk, &local_item, 0, true)?;
                            copy_changes.push(SyncPushChange {
                                id: copy_row.id,
                                record_scope: RecordScope::Item,
                                expected_revision: 0,
                                deleted: copy_row.deleted,
                                envelope: copy_row.envelope.clone(),
                            });
                            store.upsert_local_record(&copy_row)?;
                        }
                        RecordScope::Folder => {
                            let mut local_folder: Folder = decrypt_vault_record(
                                &vk,
                                account.user_id,
                                local_row.id,
                                RecordScope::Folder,
                                &local_row.envelope,
                            )?;
                            if local_folder.id != local_row.id {
                                bail!(
                                    "冲突记录 {} 明文 folder.id ({}) 不一致",
                                    local_row.id,
                                    local_folder.id
                                );
                            }
                            local_folder.id = Uuid::new_v4();
                            local_folder.name = format!(
                                "{} [Conflict {}]",
                                local_folder.name,
                                now.format("%Y%m%d-%H%M%S")
                            );
                            local_folder.updated_at = now;
                            let copy_row =
                                encrypt_folder_row(&account, &vk, &local_folder, 0, true)?;
                            copy_changes.push(SyncPushChange {
                                id: copy_row.id,
                                record_scope: RecordScope::Folder,
                                expected_revision: 0,
                                deleted: copy_row.deleted,
                                envelope: copy_row.envelope.clone(),
                            });
                            store.upsert_local_record(&copy_row)?;
                        }
                    }
                }

                // 将服务端最新版本写回原记录 ID
                let server_rec = &conflict.server_record;
                let server_row = crate::store::LocalRecordRow {
                    id: server_rec.id,
                    record_scope: server_rec.record_scope,
                    revision: server_rec.revision,
                    base_revision: server_rec.revision,
                    deleted: server_rec.deleted,
                    dirty: false,
                    updated_at: server_rec.updated_at,
                    envelope: server_rec.envelope.clone(),
                };
                store.upsert_local_record(&server_row)?;
            }

            if !copy_changes.is_empty() {
                let _ = push_in_batches(&client, store, &copy_changes).await?;
            }
        }
    }

    // 分页拉取远端增量（从本地 last_synced_revision 之后开始）
    let mut cursor = store.require_account()?.last_synced_revision;
    let mut pulled_count = 0usize;

    let latest_revision = loop {
        let pull_resp = client
            .pull_sync(store, cursor, Some(PULL_PAGE_LIMIT))
            .await?;
        pulled_count += pull_resp.records.len();

        if pull_resp.has_more {
            let Some(last_rec) = pull_resp.records.last() else {
                store.apply_pulled_records(&pull_resp.records, pull_resp.latest_revision)?;
                break pull_resp.latest_revision;
            };
            let next_cursor = last_rec.revision;
            if next_cursor <= cursor {
                store.apply_pulled_records(&pull_resp.records, next_cursor)?;
                break pull_resp.latest_revision;
            }
            store.apply_pulled_records(&pull_resp.records, next_cursor)?;
            cursor = next_cursor;
        } else {
            store.apply_pulled_records(&pull_resp.records, pull_resp.latest_revision)?;
            break pull_resp.latest_revision;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "pushed": pushed_count,
                "conflicts": conflict_count,
                "pulled": pulled_count,
                "latest_revision": latest_revision
            }))?
        );
    } else {
        println!(
            "同步完成: 推送 {pushed_count} 条，冲突保留副本 {conflict_count} 条，拉取 {pulled_count} 条，当前修订号 {latest_revision}"
        );
    }
    Ok(())
}
