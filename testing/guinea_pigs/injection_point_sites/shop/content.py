"""Texts of the shop that do not live in the database."""

CATEGORIES = {"tents": "Tents, tarps and blankets", "packs": "Packs and bags", "stoves": "Stoves", "lamps": "Lamps"}

STORES = [
    {"name": "Northgate", "address": "4 Tannery Lane, Northgate", "hours": "Mon to Sat, 9 to 18"},
    {"name": "Harbour Row", "address": "Unit 12, Harbour Row", "hours": "Tue to Sun, 10 to 19"},
    {"name": "Millbrook", "address": "The Old Mill, Millbrook", "hours": "Fri to Sun, 10 to 17"},
]

REGISTRIES = {
    "RG-2041": ["Stagbeck picnic blanket", "Hearthstone wood stove"],
    "RG-2057": ["Larkfell two-person tent", "Larkfell footprint", "Glimmer camp lamp"],
}

JOURNAL = {
    "packing-light": {"title": "Packing light without being cold", "date": "2025-04-22", "by": "Isolde Marr",
        "text": ["Lay everything on the floor and take away a third of it. What is left is still too much, "
                 "but you will only learn that on the second day.",
                 "Keep the warm layer at the top of the pack. You will want it at the first stop, not at the last."]},
    "care-of-canvas": {"title": "The care of canvas", "date": "2025-04-03", "by": "Tobin Hale",
        "text": ["Canvas likes to be dry when it is folded. If you must pack it wet, open it again the same evening.",
                 "Once a year, rub the wax bar along the seams and warm it with a hair dryer until it sinks in."]},
    "stove-in-wind": {"title": "Cooking in wind", "date": "2025-03-14", "by": "Isolde Marr",
        "text": ["Half the fuel in a canister goes to heating the hillside. A windshield pays for itself in a week.",
                 "Boil only the water you drink. A lid saves a minute each time."]},
    "first-night-out": {"title": "A first night out with children", "date": "2025-02-09", "by": "Perrin Ashdown",
        "text": ["Choose a site you can leave. Knowing that the car is ten minutes away makes everyone braver.",
                 "Bring one lamp per child and let them switch it on as often as they like."]},
}

EVENTS = [
    {"title": "Stove repair evening", "date": "2025-04-24", "where": "Northgate", "text": "Bring a stove, leave with a clean jet."},
    {"title": "Map reading for beginners", "date": "2025-04-12", "where": "Millbrook", "text": "Two hours indoors, one hour in the woods."},
    {"title": "Tent pitching race", "date": "2025-03-29", "where": "Harbour Row", "text": "Teams of two. The record is 3:41."},
    {"title": "Re-waxing workshop", "date": "2025-03-08", "where": "Northgate", "text": "Bring a jacket or a duffel."},
]

FAQ = [
    ("How long does delivery take?", "Two to four working days on the mainland and up to six on the islands."),
    ("Can I return a tent I have pitched once?", "Yes, within thirty days, if it is dry and complete."),
    ("Do you repair gear bought elsewhere?", "We do, if we have the parts. Ask at the Northgate counter."),
    ("Which stove fits which canister?", "All our gas stoves take the common screw canister."),
    ("Do you hire out equipment?", "Family tents and stoves, from Friday to Monday, at Millbrook only."),
]

PAGES = {
    "about": {"title": "About us", "paragraphs": [
        "Quillhaven Outfitters opened in 1998 with one table of second-hand stoves. Today we are twenty-two people in three stores.",
        "We sell gear we use ourselves and we keep spare parts for everything on the shelf."]},
    "delivery": {"title": "Delivery", "paragraphs": [
        "Orders placed before noon leave the same day. Standard delivery costs 4.90 and is free above 80.00.",
        "Long items such as tarps and poles travel by a separate carrier and may arrive a day later."]},
    "returns": {"title": "Returns", "paragraphs": [
        "Send anything back within thirty days. Put the slip from your parcel in the box and leave it at a parcel point.",
        "We pay the return for goods that arrive broken."]},
    "size-guide": {"title": "Size guide", "paragraphs": [
        "Measure your back from the bony bump at the neck to the top of the hips. Up to 45 cm take a small pack, up to 51 cm a medium.",
        "A tent for two is 130 cm wide. If you like to spread out, choose the next size."]},
    "repairs": {"title": "Repairs", "paragraphs": [
        "Our bench at Northgate fixes zips, poles, buckles and stove jets. Most repairs take a week.",
        "A patch costs 6.00, a new zip 24.00. We call you before we do anything that costs more."]},
}
