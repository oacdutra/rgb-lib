use sea_orm_migration::{prelude::*, schema::*};

/// Outputs of the wallet whose key is tweaked (e.g. a tapret commitment): BDK can't find them
/// from the descriptor, so the data to recognize and spend them is kept here.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(TweakedTxo::Table)
                    .if_not_exists()
                    .col(pk_auto(TweakedTxo::Idx))
                    .col(string(TweakedTxo::Txid))
                    .col(big_unsigned(TweakedTxo::Vout))
                    .col(string(TweakedTxo::InternalKey))
                    .col(string(TweakedTxo::KeyOrigin))
                    .col(string(TweakedTxo::MerkleRoot))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                sea_query::Index::create()
                    .name("idx-tweakedtxo-txid-vout")
                    .table(TweakedTxo::Table)
                    .col(TweakedTxo::Txid)
                    .col(TweakedTxo::Vout)
                    .unique()
                    .clone(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(TweakedTxo::Table).to_owned())
            .await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum TweakedTxo {
    Table,
    Idx,
    Txid,
    Vout,
    InternalKey,
    KeyOrigin,
    MerkleRoot,
}
