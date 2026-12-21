//! Top-level domains the IOC extraction accepts in free text.
//!
//! Every country code, and the generic ones in common use (or in common
//! abuse). It is not the whole IANA list, on purpose: most of the 1,400
//! names there are words that logs are full of. Where the context says
//! that a value is a host (a URL, a `QueryName` field, a defanged value),
//! a name under any other suffix is still listed, as one that is not known
//! to be public.

const CC: &str = "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj \
bm bn bo br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk \
dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt \
gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw \
ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw \
mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re \
ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj \
tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw";

const GENERIC: &str = "com net org info biz edu gov mil int arpa aero asia cat coop jobs mobi \
museum name post pro tel travel xxx onion \
academy accountant accountants agency amsterdam app army art associates attorney auction audio \
baby band bank bar bargains barcelona bayern beauty beer berlin best bet bid bike bingo bio \
black blog blue boats bond boo boston boutique broker brussels build builders business buzz cab \
cafe cam camera camp capital car cards care career careers cars casa cash casino catering center \
ceo cfd charity chat cheap christmas church city claims cleaning click clinic clothing cloud \
club coach codes coffee college cologne community company computer condos construction \
consulting contact contractors cooking cool country coupons courses credit creditcard cricket \
cruises cyou dad dance date dating day deals degree delivery democrat dental dentist design dev \
diamonds diet digital direct directory discount doctor dog domains download earth eco education \
email energy engineer engineering enterprises equipment esq estate events exchange expert \
exposed express fail faith family fan fans farm fashion finance financial fish fishing fit \
fitness flights florist flowers foo football forex forsale foundation frl fun fund furniture \
futbol fyi gallery game games garden gay gdn gift gifts gives glass global gmbh gold golf goog \
google graphics gratis green gripe group guide guitars guru hair hamburg haus health healthcare \
help hiphop hockey holdings holiday homes horse hospital host hosting house how icu immo \
immobilien inc industries ing ink institute insurance insure international investments irish \
istanbul jetzt jewelry juegos kaufen kim kitchen kiwi koeln land lat lawyer lease legal lgbt \
life lighting limited limo link live llc loan loans lol london lotto love ltd ltda luxe luxury \
maison makeup management market marketing markets mba media melbourne meme memorial men menu \
miami moda moe mom monster mortgage moscow motorcycles mov movie nagoya name network new news \
nexus ngo ninja nrw nyc observer okinawa one ong onl online ooo organic osaka page paris \
partners parts party pet pharmacy phd photo photography photos pics pictures pink pizza place \
plumbing plus poker porn press prod productions prof promo properties property protection pub \
pw quebec quest racing realty recipes red rehab reise reisen rent rentals repair report \
republican rest restaurant review reviews rich rip rocks rodeo rsvp rugby run saarland sale \
salon sarl sbs school schule science scot security select services sex sexy shiksha shoes shop \
shopping show singles site ski skin soccer social software solar solutions soy space sport \
spot srl storage store stream studio study style sucks supplies supply support surf surgery \
swiss sydney systems taipei tattoo tax taxi team tech technology tennis theater theatre tickets \
tienda tips tires tirol today tokyo tools top tours town toys trade trading training tube \
uno university vacations vegas ventures vet viajes video villas vin vip vision vodka vote \
voting voto voyage wales wang watch webcam website wedding wiki win wine work works world wtf \
xin xyz yachts yoga yokohama zip zone";

/// Suffixes of private networks and names reserved by RFC 2606 / 6761 /
/// 8375: never public, never sent to anyone.
const INTERNAL: &str = "local lan internal intranet intra corp home localdomain private localhost \
test example invalid arpa domain workgroup priv loc dom";

/// Suffixes that are far more often a file extension or a member of an
/// object in a log than a domain: a bare name needs a hint (its field, a
/// URL, a mail address) or a registry second level (`com.pl`).
const FILE_LIKE: &str = "sh py rs zip mov md ps so cat pub pm la mk ax java foo cab";
/// The same, but three labels are enough (`cdn.site.pl`).
const SOFT: &str = "pl id name data date app run show select menu new events host management \
security int";

fn set(words: &'static str) -> rustc_hash::FxHashSet<&'static str> {
    words.split_ascii_whitespace().collect()
}

macro_rules! table {
    ($name:ident, $($words:expr),+) => {
        pub(crate) fn $name(tld: &str) -> bool {
            static T: std::sync::OnceLock<rustc_hash::FxHashSet<&'static str>> =
                std::sync::OnceLock::new();
            T.get_or_init(|| {
                let mut s = rustc_hash::FxHashSet::default();
                $(s.extend(set($words));)+
                s
            })
            .contains(tld)
        }
    };
}

table!(listed, CC, GENERIC);
table!(internal, INTERNAL);
table!(file_like, FILE_LIKE);
table!(soft, SOFT);

/// A public top-level domain (lower case).
pub fn known(tld: &str) -> bool {
    listed(tld) || (tld.len() > 5 && tld.starts_with("xn--"))
}
