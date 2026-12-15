//! Word lists for the description codec (see `description.rs`).
//!
//! Each list holds exactly 256 lower-case ASCII words, so one slot carries one
//! byte. A word appears in at most one list, and the plurals (`NOUNS` + `s`) and
//! third-person verbs (`VERBS` + `s`) derived from them collide with nothing; the
//! tests in `description.rs` check this. Nouns and verbs end in a letter that
//! takes a plain `s`.

/// Adjectives, at most six letters.
pub(super) const ADJECTIVES: [&str; 256] = [
    "quiet", "golden", "little", "old", "blue", "green", "red", "lazy", "happy", "hidden",
    "bright", "kind", "calm", "cool", "warm", "cold", "soft", "loud", "pale", "dark", "deep",
    "slow", "fast", "quick", "sharp", "sweet", "salty", "sunny", "rainy", "windy", "misty",
    "snowy", "dusty", "rusty", "tiny", "huge", "grand", "plain", "fancy", "proud", "shy", "brave",
    "bold", "wise", "gentle", "silent", "clever", "humble", "lucky", "early", "late", "young",
    "fresh", "crisp", "smooth", "rough", "tidy", "messy", "lively", "merry", "jolly", "cosy",
    "neat", "odd", "rare", "royal", "noble", "wild", "tame", "free", "busy", "idle", "empty",
    "full", "thin", "wide", "narrow", "broad", "steep", "flat", "round", "hollow", "velvet",
    "silky", "woolly", "amber", "ivory", "coral", "azure", "white", "black", "brown", "gray",
    "pink", "rosy", "mauve", "teal", "lilac", "mossy", "leafy", "sandy", "stony", "muddy", "icy",
    "foggy", "cloudy", "stormy", "clear", "bare", "lush", "dense", "sparse", "ripe", "raw", "sour",
    "bitter", "spicy", "minty", "fruity", "nutty", "smoky", "toasty", "crusty", "creamy", "juicy",
    "tangy", "mild", "heavy", "light", "solid", "soggy", "damp", "dry", "moist", "fluffy", "fuzzy",
    "furry", "shaggy", "spiky", "bumpy", "lumpy", "curly", "wavy", "tilted", "bent", "shiny",
    "glossy", "dull", "matte", "blunt", "jagged", "rugged", "mighty", "modest", "polite", "formal",
    "casual", "eager", "keen", "steady", "stable", "firm", "loose", "tight", "snug", "roomy",
    "lonely", "nearby", "remote", "local", "modern", "urban", "rural", "inland", "upper", "inner",
    "outer", "middle", "final", "first", "second", "third", "last", "next", "prior", "former",
    "recent", "daily", "weekly", "yearly", "hourly", "sleepy", "dreamy", "drowsy", "serene",
    "placid", "still", "hushed", "muted", "faint", "subtle", "vivid", "loyal", "fair", "honest",
    "candid", "frank", "tender", "caring", "useful", "handy", "nimble", "agile", "brisk", "cheeky",
    "witty", "funny", "comic", "silly", "zany", "goofy", "clumsy", "dapper", "sleek", "slim",
    "stout", "sturdy", "robust", "hardy", "tough", "strong", "weak", "frail", "supple", "stiff",
    "rigid", "limp", "stale", "musty", "fusty", "airy", "breezy", "gusty", "balmy", "arctic",
    "polar", "alpine", "marine", "lunar", "solar", "cosmic", "starry", "sunlit", "shady", "dim",
    "gloomy",
];

/// Singular nouns, at most six letters; the plural adds `s`.
pub(super) const NOUNS: [&str; 256] = [
    "harbor", "garden", "corner", "table", "bridge", "cabin", "market", "lounge", "circle",
    "meadow", "river", "lake", "pond", "brook", "creek", "hill", "canyon", "cave", "island",
    "shore", "cove", "dune", "desert", "forest", "grove", "wood", "glade", "field", "farm", "barn",
    "mill", "tower", "castle", "palace", "temple", "chapel", "school", "office", "shop", "store",
    "stall", "diner", "tavern", "inn", "hotel", "hostel", "camp", "tent", "hut", "shed", "attic",
    "cellar", "wall", "door", "gate", "fence", "path", "road", "lane", "street", "square", "plaza",
    "park", "yard", "court", "pier", "dock", "boat", "ship", "sail", "anchor", "oar", "raft",
    "canoe", "kayak", "wagon", "cart", "bike", "train", "tram", "plane", "kite", "rocket", "comet",
    "planet", "star", "moon", "sun", "cloud", "rain", "rug", "frost", "storm", "wind", "breeze",
    "fog", "mist", "window", "tide", "wave", "spring", "stream", "rapid", "otter", "bear", "poem",
    "elk", "song", "hare", "rabbit", "tune", "rat", "badger", "beaver", "mole", "bat", "owl",
    "hawk", "eagle", "falcon", "raven", "crow", "robin", "wren", "swan", "verse", "duck", "heron",
    "crane", "stork", "gull", "tern", "pigeon", "dove", "parrot", "lark", "swift", "hen", "horse",
    "mule", "cow", "bull", "tale", "lamb", "goat", "pig", "dog", "cat", "kitten", "lion", "tiger",
    "cougar", "zebra", "camel", "llama", "ape", "lemur", "frog", "toad", "newt", "turtle",
    "lizard", "snake", "chord", "note", "desk", "pike", "eel", "shark", "whale", "seal", "crab",
    "shrimp", "clam", "oyster", "snail", "slug", "worm", "bee", "wasp", "ant", "moth", "beetle",
    "spider", "oak", "elm", "pine", "fir", "cedar", "maple", "willow", "aspen", "alder", "poplar",
    "palm", "fern", "vine", "rose", "tulip", "violet", "orchid", "clover", "mint", "sage", "thyme",
    "basil", "apple", "pear", "plum", "grape", "melon", "lemon", "lime", "orange", "olive", "fig",
    "date", "nut", "acorn", "seed", "bean", "pea", "quilt", "map", "chart", "oat", "letter",
    "grain", "frame", "bun", "roll", "cake", "pie", "tart", "cookie", "jam", "soup", "stew",
    "salad", "pasta", "noodle", "pizza", "burger", "cheese", "pillow", "chair", "album", "tea",
    "coffee", "mirror", "juice", "wine", "ale", "cider", "book", "page",
];

/// Verbs in the plural form, at most six letters; the singular adds `s`.
pub(super) const VERBS: [&str; 256] = [
    "gather", "wander", "guard", "follow", "greet", "hold", "find", "call", "wait", "rest",
    "sleep", "dance", "sing", "drift", "linger", "roam", "travel", "visit", "climb", "build",
    "mend", "plant", "grow", "pick", "fill", "open", "close", "lift", "raise", "lower", "pull",
    "pack", "send", "bring", "take", "give", "share", "trade", "sell", "lend", "borrow", "keep",
    "leave", "meet", "join", "split", "chase", "hunt", "throw", "kick", "bounce", "skip", "jump",
    "leap", "hop", "run", "walk", "stroll", "swim", "dive", "float", "row", "paddle", "soar",
    "glide", "hover", "spin", "turn", "twist", "bend", "fold", "wrap", "tie", "weave", "sew",
    "knit", "bake", "roast", "boil", "stir", "pour", "spill", "drip", "soak", "rinse", "scrub",
    "sweep", "clean", "sort", "stack", "order", "count", "weigh", "draw", "write", "read",
    "recite", "chant", "hum", "strum", "chime", "ding", "clap", "snap", "tap", "knock", "rattle",
    "shake", "quiver", "shiver", "glow", "shine", "gleam", "glint", "burn", "melt", "freeze",
    "thaw", "rise", "fall", "sink", "settle", "land", "arrive", "depart", "return", "enter",
    "exit", "pause", "stop", "start", "begin", "end", "quit", "learn", "guide", "lead", "steer",
    "direct", "rule", "serve", "help", "aid", "save", "rescue", "shield", "defend", "trust",
    "hope", "dream", "wonder", "ponder", "think", "know", "doubt", "fear", "love", "like", "adore",
    "savor", "taste", "smell", "sense", "feel", "hear", "listen", "speak", "talk", "chat",
    "murmur", "mutter", "shout", "cheer", "laugh", "smile", "grin", "frown", "sigh", "yawn", "bow",
    "nod", "point", "show", "hide", "seek", "notice", "spot", "see", "look", "gaze", "stare",
    "peek", "glance", "blink", "wake", "rouse", "ripple", "flow", "surge", "swell", "crest",
    "tumble", "slide", "slip", "trip", "mark", "trace", "plan", "plot", "design", "shape", "carve",
    "cut", "slice", "chop", "trim", "clip", "shave", "scrape", "rub", "comb", "braid", "bloom",
    "sprout", "ripen", "reap", "sow", "spread", "cover", "hoist", "haul", "drag", "tow", "tug",
    "fling", "aim", "shoot", "load", "unload", "mount", "ride", "drive", "moor", "tether", "bind",
    "link", "unite", "blend", "merge", "fuse", "weld", "forge", "mold", "cast", "print", "repeat",
];
