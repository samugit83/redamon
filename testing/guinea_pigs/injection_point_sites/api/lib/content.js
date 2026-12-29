// Texts of the information pages.
const pages = {
  "/about": ["About Skiffpost", ["Skiffpost moves parcels between four towns around the sound, by van, ferry and bike.",
    "This is the site for people who connect a shop or a warehouse to our API. The company has fourteen developers and one very old coffee machine."]],
  "/docs/start": ["Getting started", ["Create a shop in the console, copy its key and send your first search for a depot.",
    "All answers are JSON. Times are in the local time of the depot."]],
  "/docs/keys": ["Keys", ["Send your key in the Authorization header as a bearer token. Public lookups such as depots and carriers need no key.",
    "A key belongs to one shop. Make a new one when a colleague leaves."]],
  "/docs/errors": ["Errors", ["A 400 means that the request misses something, a 401 that the key is absent. We answer 404 for things that are not there.",
    "Each error has one field, error, with a sentence for the person who reads your log."]],
  "/docs/limits": ["Limits", ["Sixty requests a minute for free shops, six hundred for paying ones.",
    "Searches return at most fifty entries."]],
  "/guides/labels": ["Printing labels", ["Use matt rolls for thermal printers. Gloss rolls smear when the parcel gets warm.",
    "Leave three millimetres around the bar code."]],
  "/guides/returns": ["Handling returns", ["Put a return label in the box and the parcel comes back without a phone call.",
    "Refund when the state is received, not when it is on its way."]],
  "/guides/pickup": ["Planning a pickup", ["Vans leave the depots at eight and at two. Book before seven or before one.",
    "More than thirty parcels? Ask for a crate."]],
  "/pricing": ["Pricing", ["The first hundred parcels each month cost nothing. After that you pay 0.12 per label.",
    "Ferry freight is billed by weight, see the console."]],
  "/changelog": ["Changelog", ["2.6: search in returns, new depot in Torrin.", "2.5: banners and badges for shop pages.",
    "2.4: route codes can be tried out before the first parcel leaves."]],
  "/terms": ["Terms", ["Be kind to the depots, label your parcels, pay your bill within thirty days.",
    "We do not carry animals, paint or anything that ticks."]],
};

const routes = {
  "NVK-OST": ["Norvik east", "Brigsund ferry", "Torrin"],
  "HLM-01": ["Halmsted", "Norvik west"],
  "TOR-01": ["Torrin", "Halmsted", "Norvik west"],
};

module.exports = { pages, routes };
