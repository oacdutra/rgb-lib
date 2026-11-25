//! Add `batch_transfer.quota` (null for a single-use invoice) and `transfer.invoice_idx`, which
//! points a transfer received to an invoice with a quota to the transfer of the invoice.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(BatchTransfer::Table)
                    .add_column(ColumnDef::new(BatchTransfer::Quota).integer().null())
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Transfer::Table)
                    .add_column(ColumnDef::new(Transfer::InvoiceIdx).integer().null())
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Transfer::Table)
                    .drop_column(Transfer::InvoiceIdx)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(BatchTransfer::Table)
                    .drop_column(BatchTransfer::Quota)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }
}

#[derive(DeriveIden)]
pub enum BatchTransfer {
    Table,
    Quota,
}

#[derive(DeriveIden)]
pub enum Transfer {
    Table,
    InvoiceIdx,
}
