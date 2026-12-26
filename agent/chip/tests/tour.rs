//! The shop of `README.md`'s tour, as it is written there.

use vos_chip::prelude::*;
use vos_chip::testing::Agent;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Sale {
    pub price: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum ShopError {
    #[codec(index = 0)]
    NoSale,
}

#[chip]
pub struct Shop {
    /// One value.
    total: Datum<u64>,
    /// Rows by key. `Ordered` keeps them in key order: here each seller's
    /// sales, by time.
    sales: Table<(u32, u64), Sale, Ordered>,
}

#[messages]
impl Shop {
    #[msg]
    pub async fn sell(&mut self, ctx: &mut Command<Self>, seller: u32, sale: Sale) {
        self.sales.insert(&(seller, ctx.now()), &sale);
        self.total.update(|total| *total += sale.price);
    }

    /// What `seller` sold after `yesterday`.
    #[msg]
    pub async fn sold(&self, seller: u32, yesterday: u64) -> u64 {
        let mut sold = 0;
        for (_, sale) in self.sales.prefix(&seller).after(&yesterday) {
            sold += sale.price;
        }
        sold
    }

    /// Give back the last sale of `seller`, which a manager alone may.
    #[msg(role = "manager")]
    pub async fn refund(&mut self, seller: u32) -> Result<Sale, ShopError> {
        let last = self.sales.prefix(&seller).last();
        let (time, sale) = last.ok_or(ShopError::NoSale)?;
        self.sales.remove(&(seller, time));
        self.total.update(|total| *total -= sale.price);
        Ok(sale)
    }
}

#[test]
fn a_shop_sells_and_refunds() {
    let mut agent = Agent::default();
    let shop = agent.install::<Shop>();
    for (now, seller, price) in [(10, 1, 5), (20, 2, 70), (30, 1, 6)] {
        agent.now = now;
        let sale = Sale { price };
        agent.call(shop, msg::Sell { seller, sale }).unwrap();
    }
    let sold = |yesterday| msg::Sold {
        seller: 1,
        yesterday,
    };
    assert_eq!(agent.call(shop, sold(0)), Ok(11));
    assert_eq!(agent.call(shop, sold(10)), Ok(6));

    let refund = |seller| msg::Refund { seller };
    assert_eq!(agent.call(shop, refund(1)), Err(CallError::Forbidden));
    agent.grant(agent.caller, "manager");
    assert_eq!(agent.call(shop, refund(1)), Ok(Sale { price: 6 }));
    let none = Err(CallError::Failed(ShopError::NoSale));
    assert_eq!(agent.call(shop, refund(3)), none);
    agent.read(shop, |shop| assert_eq!(shop.total.get(), Some(75)));
}
