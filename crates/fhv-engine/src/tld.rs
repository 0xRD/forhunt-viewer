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

/// The other names IANA delegates (from the ICANN part of the Public Suffix
/// List of 2025-04-07). Many are common words or brands: they do not
/// make a domain of a name in free text, but a host a log names under one
/// of them is a public one.
const OTHERS: &str = "aaa aarp abb abbott abbvie abc able abogado abudhabi accenture aco actor ads adult aeg aetna \
afl africa agakhan aig airbus airforce airtel akdn alibaba alipay allfinanz allstate ally \
alsace alstom amazon americanexpress americanfamily amex amfam amica analytics android \
anquan anz aol apartments apple aquarelle arab aramco archi arte asda athleta audi audible \
auspost author auto autos aws axa azure baidu banamex barclaycard barclays barefoot baseball \
basketball bauhaus bbc bbt bbva bcg bcn beats bentley bestbuy bharti bible bing blackfriday \
blockbuster bloomberg bms bmw bnpparibas boehringer bofa bom book booking bosch bostik bot \
box bradesco bridgestone broadway brother buy bzh cal call calvinklein canon capetown \
capitalone caravan case catholic cba cbn cbre cern cfa chanel channel chase chintai chrome \
cipriani circle cisco citadel citi citic clinique clubmed commbank compare comsec corsica \
coupon cpa creditunion crown crs cruise cuisinella cymru data datsun dclk dds deal dealer \
dell deloitte delta desi dhl discover dish diy dnp docs dot drive dtv dubai dunlop dupont \
durban dvag dvr eat edeka emerck epson ericsson erni eurovision eus extraspace fage \
fairwinds farmers fast fedex feedback ferrari ferrero fidelity fido film final fire \
firestone firmdale flickr flir fly food ford forum fox free fresenius frogans frontier ftr \
fujitsu gal gallo gallup gap gbiz gea gent genting george ggee giving gle globo gmail gmo \
gmx godaddy goldpoint goo goodyear gop got grainger grocery gucci guge hangout hbo hdfc \
hdfcbank helsinki here hermes hisamitsu hitachi hiv hkt homedepot homegoods homesense honda \
hot hotels hotmail hsbc hughes hyatt hyundai ibm icbc ice ieee ifm ikano imamat imdb \
infiniti intuit ipiranga ismaili ist itau itv jaguar java jcb jeep jio jll jmp jnj joburg \
jot joy jpmorgan jprs juniper kddi kerryhotels kerryproperties kfh kia kids kindle komatsu \
kosher kpmg kpn krd kred kuokgroup kyoto lacaixa lamborghini lamer lancaster landrover \
lanxess lasalle latino latrobe law lds leclerc lefrak lego lexus lidl lifeinsurance \
lifestyle like lilly lincoln living llp locker locus lotte lpl lplfinancial lundbeck madrid \
maif man mango map marriott marshalls mattel mckinsey med meet merck merckmsd microsoft mini \
mint mit mitsubishi mlb mls mma mobile moi monash money mormon moto msd mtn mtr music nab \
navy nba nec netbank netflix neustar next nextdirect nfl nhk nico nike nikon nissan nissay \
nokia norton now nowruz nowtv nra ntt obi office olayan olayangroup ollo omega open oracle \
orange origins otsuka ott ovh panasonic pars pay pccw pfizer philips phone physio pictet pid \
pin ping pioneer play playstation pnc pohl politie pramerica praxi prime progressive pru \
prudential pwc qpon radio read realestate realtor redstone redumbrella reit reliance ren \
rexroth richardli ricoh ril rio rogers room ruhr rwe ryukyu safe safety sakura samsclub \
samsung sandvik sandvikcoromant sanofi sap sas save saxo sbi scb schaeffler schmidt \
scholarships schwarz search seat secure seek sener seven sew sfr shangrila sharp shell shia \
shouji silk sina sky skype sling smart smile sncf softbank sohu song sony spa stada staples \
star statebank statefarm stc stcgroup stockholm suzuki swatch tab talk taobao target \
tatamotors tatar tci tdk temasek teva thd tiaa tjmaxx tjx tkmaxx tmall toray toshiba total \
toyota travelers travelersinsurance trust trv tui tunes tushu tvs ubank ubs unicom uol ups \
vana vanguard verisign versicherung vig viking virgin visa viva vivo vlaanderen volvo \
walmart walter wanggou watches weather weatherchannel weber wed weibo weir whoswho wien \
williamhill windows winners wme wolterskluwer woodside wow wtc xbox xerox xihuan yahoo \
yamaxun yandex yodobashi you youtube yun zappos zara zero zuerich";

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
table!(others, OTHERS);
table!(internal, INTERNAL);
table!(file_like, FILE_LIKE);
table!(soft, SOFT);

/// A public top-level domain (lower case).
pub fn known(tld: &str) -> bool {
    listed(tld) || (tld.len() > 5 && tld.starts_with("xn--"))
}

/// Any delegated top-level domain (lower case): the name can be public.
pub(crate) fn delegated(tld: &str) -> bool {
    known(tld) || others(tld)
}
