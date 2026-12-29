// What the database holds after a start.
const { MongoClient } = require("mongodb");

const depots = [
  ["NVK-OST", "Norvik", "Quay 3, Norvik", "06:00 to 22:00"], ["NVK-WST", "Norvik", "Ropewalk 18, Norvik", "08:00 to 18:00"],
  ["HLM-01", "Halmsted", "Station yard, Halmsted", "07:00 to 20:00"], ["BRG-02", "Brigsund", "Ferry road 5, Brigsund", "07:00 to 19:00"],
  ["TOR-01", "Torrin", "Mill lane 40, Torrin", "08:00 to 17:00"],
].map(([code, city, address, hours]) => ({ code, city, address, hours }));

const carriers = [
  ["Gullwing Vans", "Norvik", "van"], ["Pedalpost", "Norvik", "cargo bike"], ["Halmsted Haulage", "Halmsted", "lorry"],
  ["Sound Ferries Freight", "Brigsund", "ferry"], ["Torrin Couriers", "Torrin", "van"],
].map(([name, city, vehicle]) => ({ name, city, vehicle }));

const packaging = [
  ["Letter box", "card", "24 x 16 x 3 cm", 0.35], ["Book wrap", "card", "31 x 22 x 6 cm", 0.6], ["Parcel box M", "card", "40 x 30 x 20 cm", 1.1],
  ["Padded bag", "paper", "26 x 18 cm", 0.4], ["Gusset bag", "paper", "45 x 32 cm", 0.55], ["Return crate", "plastic", "60 x 40 x 32 cm", 8.5],
  ["Bottle sleeve", "pulp", "36 x 12 cm", 0.8],
].map(([name, material, size, price]) => ({ name, material, size, price }));

const labels = [
  ["Standard 4x6", "matt", 500, 9.5], ["Standard 4x8", "matt", 400, 11], ["Photo badge", "gloss", 200, 14],
  ["Freezer label", "coated", 250, 17.5], ["Return label", "matt", 250, 6.2],
].map(([name, finish, perRoll, price]) => ({ name, finish, perRoll, price }));

const shipments = [
  ["SP-10442", "Norvik", "delivered", 2.4], ["SP-10457", "Halmsted", "in transit", 0.8], ["SP-10460", "Torrin", "at depot", 12.1],
  ["SP-10471", "Brigsund", "in transit", 3.3],
].map(([reference, to, state, kilos]) => ({ reference, to, state, kilos }));

const returns = [
  ["RT-2210", "Too small", "refunded"], ["RT-2214", "Arrived twice", "on its way"], ["RT-2219", "Changed my mind", "received"],
].map(([reference, reason, state]) => ({ reference, reason, state }));

const seed = { depots, carriers, packaging, labels, shipments, returns };

async function connect(url) {
  for (let attempt = 1; ; attempt += 1) {
    const client = new MongoClient(url, { serverSelectionTimeoutMS: 2000 });
    try {
      await client.connect();
      const db = client.db("skiffpost");
      for (const [name, items] of Object.entries(seed)) {
        await db.collection(name).deleteMany({});
        await db.collection(name).insertMany(items.map((item) => ({ ...item })));
      }
      return db;
    } catch (error) {
      await client.close();
      if (attempt >= 60) throw error;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
}

module.exports = { connect };
