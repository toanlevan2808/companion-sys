from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ogk_shared.safety_policy import is_protected_web_domain


@dataclass(frozen=True)
class WebCategorySpec:
    id: str
    name: str
    description: str
    default_reason_block: str
    default_reason_limit: str


WEB_CATEGORIES_6: tuple[WebCategorySpec, ...] = (
    WebCategorySpec(
        id="education",
        name="Giáo dục",
        description="Cổng học trực tuyến, từ điển, khoa học, thư viện trường học (*.edu, *.edu.vn).",
        default_reason_block="Cổng giáo dục luôn được ưu tiên mở để hỗ trợ con học tập.",
        default_reason_limit="Ưu tiên hoàn thành bài học trước khi chuyển sang nội dung khác.",
    ),
    WebCategorySpec(
        id="entertainment",
        name="Giải trí",
        description="Video, âm nhạc, phim hoạt hình, tin tức đại chúng và đọc truyện.",
        default_reason_block="Nội dung giải trí tạm khóa để con tập trung học tập.",
        default_reason_limit="Nhóm giải trí chỉ mở trong khung giờ thư giãn theo thỏa thuận.",
    ),
    WebCategorySpec(
        id="social",
        name="Mạng xã hội",
        description="Mạng xã hội, video ngắn, diễn đàn và ứng dụng nhắn tin công cộng.",
        default_reason_block="Mạng xã hội tạm chặn với lứa tuổi 6–11 để bảo vệ sự tập trung và an toàn trực tuyến.",
        default_reason_limit="Mạng xã hội chỉ mở có giới hạn theo thỏa thuận gia đình.",
    ),
    WebCategorySpec(
        id="games",
        name="Trò chơi",
        description="Cổng game trực tuyến, nền tảng phát hành game và livestream trò chơi.",
        default_reason_block="Các trang trò chơi tạm chặn để con dành thời gian cho bài học và vận động.",
        default_reason_limit="Trò chơi bị giới hạn theo ngân sách phút mỗi ngày.",
    ),
    WebCategorySpec(
        id="inappropriate",
        name="Không phù hợp lứa tuổi",
        description="Cờ bạc, cá cược, bạo lực cực đoan, lừa đảo giả mạo và phần mềm không an toàn.",
        default_reason_block="Trang web thuộc nhóm không phù hợp lứa tuổi / tiềm ẩn rủi ro an toàn cho trẻ.",
        default_reason_limit="Nội dung cần cảnh báo an toàn trước khi truy cập.",
    ),
    WebCategorySpec(
        id="uncategorized",
        name="Chưa phân loại",
        description="Tên miền mới hoặc chưa có trong danh mục phân loại đã kiểm duyệt.",
        default_reason_block="Trang web chưa được phân loại an toàn — mặc định chặn ở chế độ 6–11 tuổi.",
        default_reason_limit="Trang web chưa phân loại cần hỏi ý kiến phụ huynh nếu con cần dùng để học.",
    ),
)

WEB_CATEGORY_BY_ID: dict[str, WebCategorySpec] = {
    spec.id: spec for spec in WEB_CATEGORIES_6
}

# Mapping legacy 5-category IDs to the canonical 6 categories for seamless DB migration
LEGACY_WEB_CATEGORY_MAP: dict[str, str] = {
    "web-edu": "education",
    "education": "education",
    "web-social": "social",
    "social": "social",
    "web-adult": "inappropriate",
    "adult": "inappropriate",
    "web-gambling": "inappropriate",
    "gambling": "inappropriate",
    "web-violence": "inappropriate",
    "violence": "inappropriate",
    "entertainment": "entertainment",
    "games": "games",
    "inappropriate": "inappropriate",
    "uncategorized": "uncategorized",
}

AGE_TIER_WEB_DEFAULTS: dict[str, dict[str, str]] = {
    "6-8": {
        "education": "allow",
        "entertainment": "block",
        "social": "block",
        "games": "block",
        "inappropriate": "block",
        "uncategorized": "block",
    },
    "9-11": {
        "education": "allow",
        "entertainment": "limit",
        "social": "block",
        "games": "block",
        "inappropriate": "block",
        "uncategorized": "block",
    },
    "12-14": {
        "education": "allow",
        "entertainment": "limit",
        "social": "limit",
        "games": "limit",
        "inappropriate": "block",
        "uncategorized": "limit",
    },
}


def get_default_web_categories_for_age(age_tier: str = "9-11") -> list[dict[str, Any]]:
    tier_map = AGE_TIER_WEB_DEFAULTS.get(age_tier, AGE_TIER_WEB_DEFAULTS["9-11"])
    rows: list[dict[str, Any]] = []
    for spec in WEB_CATEGORIES_6:
        policy = tier_map.get(spec.id, "block")
        reason: str | None = None
        if policy == "block":
            reason = spec.default_reason_block
        elif policy == "limit":
            reason = spec.default_reason_limit
        rows.append(
            {
                "id": spec.id,
                "name": spec.name,
                "policy": policy,
                "reason": reason,
                "description": spec.description,
            }
        )
    return rows


# === Domain Classification Catalog (>= 200 safe public / synthetic entries across 6 categories) ===
# STRICT SAFETY RULE: ZERO adult-content domains or adult keywords anywhere.
# All domains are public educational/news/platform domains or clearly synthetic *.example.* entries.

_EDUCATION_DOMAINS: tuple[tuple[str, str], ...] = (
    ("khanacademy.org", "Nền tảng học Toán & Khoa học miễn phí"),
    ("coursera.org", "Khóa học trực tuyến đại học quốc tế"),
    ("edx.org", "Khóa học mở trực tuyến"),
    ("mit.edu", "Học liệu mở Viện Công nghệ Massachusetts"),
    ("ocw.mit.edu", "Tài liệu môn học công khai MIT"),
    ("scratch.mit.edu", "Lập trình kéo thả cho học sinh"),
    ("code.org", "Học khoa học máy tính cơ bản"),
    ("duolingo.com", "Học ngoại ngữ tương tác"),
    ("wikipedia.org", "Bách khoa toàn thư mở"),
    ("en.wikipedia.org", "Bách khoa toàn thư tiếng Anh"),
    ("vi.wikipedia.org", "Bách khoa toàn thư tiếng Việt"),
    ("moet.gov.vn", "Cổng thông tin Bộ Giáo dục và Đào tạo"),
    ("hust.edu.vn", "Đại học Bách khoa Hà Nội"),
    ("vnu.edu.vn", "Đại học Quốc gia Hà Nội"),
    ("vnedu.vn", "Hệ sinh thái giáo dục số vnEdu"),
    ("smas.edu.vn", "Hệ thống quản lý học đường SMAS"),
    ("olm.vn", "Học trực tuyến Toán & Tiếng Việt OLM"),
    ("vio.edu.vn", "Đấu trường Toán học VioEdu"),
    ("hocmai.vn", "Nền tảng học trực tuyến HOCMAI"),
    ("tuyensinh247.com", "Thư viện bài giảng phổ thông"),
    ("ioe.vn", "Olympic Tiếng Anh trên Internet"),
    ("violympic.vn", "Cuộc thi Toán và Vật lý Violympic"),
    ("quizlet.com", "Thẻ ghi nhớ từ vựng & ôn bài"),
    ("geogebra.org", "Công cụ hình học và đồ thị tương tác"),
    ("wolframalpha.com", "Máy tính tri thức và giải toán từng bước"),
    ("brilliant.org", "Luyện tư duy Toán và STEM"),
    ("ted.com", "Bài diễn thuyết giáo dục TED"),
    ("ed.ted.com", "Video bài học ngắn TED-Ed"),
    ("nationalgeographic.com", "Khoa học tự nhiên và địa lý"),
    ("kids.nationalgeographic.com", "Khoa học tự nhiên cho thiếu nhi"),
    ("nasa.gov", "Cơ quan Hàng không Vũ trụ NASA"),
    ("climatekids.nasa.gov", "Khoa học khí hậu cho học sinh"),
    ("bbc.co.uk", "Tài nguyên học tập BBC Bitesize"),
    ("britannica.com", "Từ điển bách khoa Britannica"),
    ("merriam-webster.com", "Từ điển Anh ngữ Merriam-Webster"),
    ("cambridge.org", "Từ điển và tài liệu học Cambridge"),
    ("oxfordlearnersdictionaries.com", "Từ điển học thuật Oxford"),
    ("typingclub.com", "Luyện gõ bàn phím 10 ngón"),
    ("blockly.games", "Trò chơi học lập trình khối Google Blockly"),
    ("python.org", "Trang chủ ngôn ngữ lập trình Python"),
    ("docs.python.org", "Tài liệu chuẩn Python"),
    ("w3schools.com", "Tài liệu học web cơ bản"),
    ("developer.mozilla.org", "Tài liệu web MDN"),
    ("tongdai111.vn", "Tổng đài Quốc gia Bảo vệ Trẻ em 111"),
    ("treem.gov.vn", "Cổng thông tin Cục Trẻ em"),
    ("google.com", "Công cụ tìm kiếm (cưỡng chế Google SafeSearch)"),
    ("google.com.vn", "Công cụ tìm kiếm Việt Nam (cưỡng chế SafeSearch)"),
    ("scholar.google.com", "Tìm kiếm tài liệu học thuật Google Scholar"),
    ("bing.com", "Công cụ tìm kiếm (cưỡng chế Bing Strict SafeSearch)"),
    ("duckduckgo.com", "Công cụ tìm kiếm (cưỡng chế DuckDuckGo SafeSearch)"),
)

_ENTERTAINMENT_DOMAINS: tuple[tuple[str, str], ...] = (
    ("youtube.com", "Nền tảng video trực tuyến (áp dụng SafeSearch/Restricted)"),
    ("youtu.be", "Liên kết rút gọn video YouTube"),
    ("ytimg.com", "Ảnh xem trước video YouTube (CDN)"),
    ("googlevideo.com", "Máy chủ phát video YouTube (CDN)"),
    ("youtube-nocookie.com", "Trình phát YouTube nhúng"),
    ("nflxvideo.net", "Máy chủ phát phim Netflix (CDN)"),
    ("nflximg.net", "Ảnh bìa phim Netflix (CDN)"),
    ("nflxext.com", "Tài nguyên giao diện Netflix"),
    ("scdn.co", "Máy chủ nhạc/ảnh Spotify (CDN)"),
    ("spotifycdn.com", "Máy chủ nội dung Spotify (CDN)"),
    ("zmdcdn.me", "Máy chủ nhạc Zing MP3 (CDN)"),
    ("netflix.com", "Phim và chương trình giải trí"),
    ("spotify.com", "Nghe nhạc trực tuyến"),
    ("soundcloud.com", "Chia sẻ âm thanh và podcast"),
    ("zingmp3.vn", "Âm nhạc trực tuyến"),
    ("nhaccuatui.com", "Nghe nhạc trực tuyến"),
    ("fptplay.vn", "Truyền hình và phim ảnh"),
    ("vieon.vn", "Nền tảng giải trí truyền hình"),
    ("tv360.vn", "Truyền hình trực tuyến"),
    ("vtv.vn", "Đài Truyền hình Việt Nam"),
    ("vtvgo.vn", "Truyền hình số quốc gia VTVgo"),
    ("htv.com.vn", "Đài Truyền hình TP.HCM"),
    ("disneyplus.com", "Phim hoạt hình và gia đình"),
    ("vimeo.com", "Video sáng tạo trực tuyến"),
    ("dailymotion.com", "Chia sẻ video giải trí"),
    ("cartoonnetwork.com", "Kênh hoạt hình thiếu nhi"),
    ("nickelodeon.com", "Giải trí thiếu nhi"),
    ("vnexpress.net", "Báo điện tử VnExpress"),
    ("tuoitre.vn", "Báo điện tử Tuổi Trẻ"),
    ("thanhnien.vn", "Báo điện tử Thanh Niên"),
    ("dantri.com.vn", "Báo điện tử Dân Trí"),
    ("vietnamnet.vn", "Báo điện tử VietNamNet"),
    ("bbc.com", "Tin tức quốc tế BBC"),
    ("cnn.com", "Tin tức quốc tế CNN"),
    ("imdb.com", "Thông tin phim ảnh và đánh giá"),
    ("rottentomatoes.com", "Đánh giá phim và chương trình"),
    ("music.apple.com", "Âm nhạc trực tuyến Apple Music"),
    ("podcasts.apple.com", "Thư viện podcast"),
    ("deezer.com", "Nghe nhạc trực tuyến"),
    ("tidal.com", "Âm nhạc chất lượng cao"),
    ("tunein.com", "Đài phát thanh trực tuyến"),
    ("plex.tv", "Thư viện media gia đình"),
    ("crunchyroll.com", "Phim hoạt hình anime"),
    ("webtoons.com", "Truyện tranh trực tuyến"),
    ("goodreads.com", "Cộng đồng review sách"),
    ("wattpad.com", "Đọc truyện trực tuyến"),
    ("kids-cinema.example.org", "Trang minh họa rạp phim thiếu nhi"),
    ("family-radio.example.com", "Trang minh họa radio gia đình"),
    ("cartoon-club.example.net", "Trang minh họa câu lạc bộ hoạt hình"),
    ("pbskids.org", "Kênh video & trò chơi học tập thiếu nhi PBS Kids"),
    ("sesamestreet.org", "Chương trình giáo dục thiếu nhi Sesame Street"),
    ("funbrain.com", "Đọc truyện & toán vui cho thiếu nhi"),
    ("highlightskids.com", "Tạp chí truyện tranh & đố vui giáo dục Highlights"),
    ("storylineonline.net", "Đọc truyện tranh thiếu nhi có giọng đọc"),
    ("nickjr.com", "Kênh hoạt hình mầm non & tiểu học Nick Jr"),
    ("pops.vn", "Kênh giải trí hoạt hình & học tập thiếu nhi POPS Kids"),
)

_SOCIAL_DOMAINS: tuple[tuple[str, str], ...] = (
    ("facebook.com", "Mạng xã hội Facebook"),
    ("fb.com", "Tên miền rút gọn Facebook"),
    ("instagram.com", "Mạng xã hội ảnh & Reels Instagram"),
    ("tiktok.com", "Mạng xã hội video ngắn TikTok"),
    ("threads.net", "Mạng xã hội Threads"),
    ("x.com", "Mạng xã hội X"),
    ("twitter.com", "Mạng xã hội Twitter/X"),
    ("snapchat.com", "Ứng dụng nhắn tin & mạng xã hội Snapchat"),
    ("reddit.com", "Diễn đàn cộng đồng Reddit"),
    ("pinterest.com", "Mạng chia sẻ bảng ảnh Pinterest"),
    ("discord.com", "Nền tảng trò chuyện nhóm Discord"),
    ("discordapp.com", "Tài nguyên và API Discord"),
    ("telegram.org", "Ứng dụng nhắn tin Telegram"),
    ("t.me", "Liên kết kênh công khai Telegram"),
    ("zalo.me", "Nhắn tin và mạng xã hội Zalo"),
    ("messenger.com", "Nhắn tin Messenger"),
    ("whatsapp.com", "Nhắn tin WhatsApp"),
    ("viber.com", "Nhắn tin Viber"),
    ("linkedin.com", "Mạng xã hội nghề nghiệp"),
    ("tumblr.com", "Blog và mạng xã hội Tumblr"),
    ("quora.com", "Mạng hỏi đáp cộng đồng"),
    ("mastodon.social", "Mạng xã hội phi tập trung Mastodon"),
    ("bsky.app", "Mạng xã hội Bluesky"),
    ("vk.com", "Mạng xã hội VK"),
    ("line.me", "Ứng dụng nhắn tin LINE"),
    ("kakaotalk.com", "Ứng dụng nhắn tin KakaoTalk"),
    ("wechat.com", "Ứng dụng nhắn tin WeChat"),
    ("skype.com", "Gọi video và trò chuyện Skype"),
    ("slack.com", "Kênh trò chuyện nhóm Slack"),
    ("clubhouse.com", "Phòng trò chuyện âm thanh"),
    ("bereal.com", "Mạng xã hội chia sẻ khoảnh khắc"),
    ("flickr.com", "Mạng chia sẻ ảnh Flickr"),
    ("meetup.com", "Cộng đồng sự kiện"),
    # Tên miền PHỤ (máy chủ ảnh/tệp/CDN) của cùng ứng dụng. Phát hiện khi kiểm thử thật:
    # bố mẹ "Cho phép" Mạng xã hội mà Zalo chỉ nhận được chữ, không tải được ảnh/sticker,
    # vì zdn.vn / zadn.vn nằm ở nhóm "Chưa phân loại" (bị chặn với trẻ 6–11 tuổi).
    ("zaloapp.com", "Máy chủ ứng dụng Zalo"),
    ("zalo.vn", "Tên miền Zalo"),
    ("zdn.vn", "Máy chủ ảnh/tệp của Zalo (CDN)"),
    ("zadn.vn", "Máy chủ tài nguyên, sticker của Zalo (CDN)"),
    ("fbcdn.net", "Máy chủ ảnh/video của Facebook (CDN)"),
    ("facebook.net", "Tài nguyên Facebook"),
    ("fbsbx.com", "Tệp đính kèm Facebook/Messenger"),
    ("cdninstagram.com", "Máy chủ ảnh/video Instagram (CDN)"),
    ("tiktokcdn.com", "Máy chủ video TikTok (CDN)"),
    ("tiktokv.com", "Máy chủ ứng dụng TikTok"),
    ("ibytedtos.com", "Máy chủ tài nguyên TikTok (ByteDance)"),
    ("byteoversea.com", "Máy chủ ứng dụng TikTok (ByteDance)"),
    ("twimg.com", "Máy chủ ảnh/video X/Twitter"),
    ("discordapp.net", "Máy chủ tệp Discord (CDN)"),
    ("discord.gg", "Liên kết mời Discord"),
    ("sc-cdn.net", "Máy chủ nội dung Snapchat (CDN)"),
    ("community-chat.example.com", "Trang minh họa diễn đàn trò chuyện"),
    ("teen-feed.example.org", "Trang minh họa bảng tin mạng xã hội"),
)

_GAME_DOMAINS: tuple[tuple[str, str], ...] = (
    ("roblox.com", "Nền tảng trò chơi trực tuyến Roblox"),
    ("rbxcdn.com", "Máy chủ tài nguyên Roblox"),
    ("minecraft.net", "Trò chơi Minecraft"),
    ("mojang.com", "Dịch vụ tài khoản Mojang / Minecraft"),
    ("steampowered.com", "Cửa hàng game Steam"),
    ("steamcommunity.com", "Cộng đồng game Steam"),
    ("epicgames.com", "Cửa hàng và launcher Epic Games"),
    ("fortnite.com", "Trò chơi Fortnite"),
    ("riotgames.com", "Nhà phát hành Riot Games"),
    ("leagueoflegends.com", "Trò chơi Liên Minh Huyền Thoại"),
    ("valorant.com", "Trò chơi Valorant"),
    ("garena.vn", "Nền tảng game Garena Việt Nam"),
    ("pubgmobile.com", "Trò chơi PUBG Mobile"),
    ("supercell.com", "Nhà phát hành game di động Supercell"),
    ("chess.com", "Cờ vua trực tuyến"),
    ("lichess.org", "Cờ vua trực tuyến mã nguồn mở"),
    ("poki.com", "Cổng mini-game trình duyệt Poki"),
    ("crazygames.com", "Cổng game trình duyệt CrazyGames"),
    ("friv.com", "Cổng mini-game trình duyệt Friv"),
    ("y8.com", "Cổng game trực tuyến Y8"),
    ("miniclip.com", "Cổng game trực tuyến Miniclip"),
    ("itch.io", "Nền tảng game độc lập Itch.io"),
    ("twitch.tv", "Livestream trò chơi Twitch"),
    ("blizzard.com", "Nhà phát hành game Blizzard"),
    ("battle.net", "Nền tảng chơi game Battle.net"),
    ("ea.com", "Nhà phát hành Electronic Arts"),
    ("ubisoft.com", "Nhà phát hành Ubisoft"),
    ("nintendo.com", "Hệ sinh thái game Nintendo"),
    ("playstation.com", "Hệ sinh thái PlayStation"),
    ("xbox.com", "Hệ sinh thái Xbox Gaming"),
    ("rockstargames.com", "Nhà phát hành Rockstar Games"),
    ("unity.com", "Nền tảng trò chơi Unity Play"),
    ("playvalorant.com", "Trang chủ Valorant khu vực"),
    ("game-hub.example.com", "Trang minh họa cổng trò chơi"),
    ("arcade-zone.example.org", "Trang minh họa khu trò chơi điện tử"),
    ("mini-quest.example.net", "Trang minh họa game nhập vai"),
    ("pixel-arena.example.com", "Trang minh họa đấu trường game"),
    ("speed-racer.example.org", "Trang minh họa game đua xe"),
    ("puzzle-quest.example.net", "Trang minh họa game giải đố"),
    ("block-craft.example.com", "Trang minh họa game xây khối"),
)

# SAFE synthetic *.example.* test domains for the "inappropriate" category
# (gambling, scam, fake gift generators, unmoderated risk — NEVER adult websites).
_INAPPROPRIATE_DOMAINS: tuple[tuple[str, str], ...] = (
    ("casino-promo.example.com", "Tên miền kiểm thử mô phỏng quảng cáo sòng bạc"),
    ("betting-odds.example.com", "Tên miền kiểm thử mô phỏng cá cược trực tuyến"),
    ("slot-jackpot.example.org", "Tên miền kiểm thử mô phỏng quay thưởng cờ bạc"),
    ("poker-club.example.net", "Tên miền kiểm thử mô phỏng đánh bài ăn tiền"),
    ("lottery-unofficial.example.com", "Tên miền kiểm thử mô phỏng xổ số không chính thức"),
    ("dice-wager.example.org", "Tên miền kiểm thử mô phỏng đặt cược"),
    ("sports-bet.example.net", "Tên miền kiểm thử mô phỏng cá độ thể thao"),
    ("extreme-stunt-risk.example.org", "Tên miền kiểm thử mô phỏng thử thách nguy hiểm"),
    ("weapon-mods.example.net", "Tên miền kiểm thử mô phỏng nội dung vũ khí"),
    ("dark-prank-forum.example.com", "Tên miền kiểm thử mô phỏng diễn đàn bạo lực/chơi xấu"),
    ("phishing-prize.example.org", "Tên miền kiểm thử mô phỏng lừa đảo trúng thưởng"),
    ("fake-robux-generator.example.net", "Tên miền kiểm thử mô phỏng trang giả mạo tặng xu game"),
    ("free-gems-scam.example.com", "Tên miền kiểm thử mô phỏng lừa đảo nạp thẻ"),
    ("malware-mirror.example.org", "Tên miền kiểm thử mô phỏng nguồn tải phần mềm rủi ro"),
    ("crack-keygen-hub.example.net", "Tên miền kiểm thử mô phỏng chia sẻ bẻ khóa phần mềm"),
    ("cheat-injector.example.com", "Tên miền kiểm thử mô phỏng công cụ gian lận"),
    ("unverified-loan.example.org", "Tên miền kiểm thử mô phỏng tín dụng không kiểm chứng"),
    ("crypto-pump-alert.example.net", "Tên miền kiểm thử mô phỏng dụ dỗ đầu tư rủi ro"),
    ("clickbait-shock.example.com", "Tên miền kiểm thử mô phỏng tin giật gân gây sốc"),
    ("horror-creepypasta.example.org", "Tên miền kiểm thử mô phỏng nội dung kinh dị không hợp trẻ 6-11"),
    ("risky-challenge.example.net", "Tên miền kiểm thử mô phỏng trào lưu nguy hiểm"),
    ("toxic-roast-board.example.com", "Tên miền kiểm thử mô phỏng bắt nạt trực tuyến"),
    ("cyberbully-anon.example.org", "Tên miền kiểm thử mô phỏng nhắn tin ẩn danh công kích"),
    ("unsafe-redirect.example.net", "Tên miền kiểm thử mô phỏng chuyển hướng không an toàn"),
    ("adware-installer.example.com", "Tên miền kiểm thử mô phỏng trình cài đặt quảng cáo"),
    ("unofficial-apk-mod.example.org", "Tên miền kiểm thử mô phỏng tệp cài đặt chỉnh sửa"),
    ("pirated-stream.example.net", "Tên miền kiểm thử mô phỏng trang phát lậu nhiều quảng cáo độc hại"),
    ("scam-survey.example.com", "Tên miền kiểm thử mô phỏng khảo sát thu thập dữ liệu trái phép"),
    ("fake-login-portal.example.org", "Tên miền kiểm thử mô phỏng trang đăng nhập giả mạo"),
    ("gambling-ads-1.example.net", "Tên miền kiểm thử mô phỏng quảng cáo cờ bạc 1"),
    ("gambling-ads-2.example.com", "Tên miền kiểm thử mô phỏng quảng cáo cờ bạc 2"),
    ("violence-clips-1.example.org", "Tên miền kiểm thử mô phỏng video bạo lực"),
    ("violence-clips-2.example.net", "Tên miền kiểm thử mô phỏng tin bạo lực cực đoan"),
    ("dangerous-diy.example.com", "Tên miền kiểm thử mô phỏng hướng dẫn tự chế nguy hiểm"),
    ("unmoderated-chat-risk.example.org", "Tên miền kiểm thử mô phỏng phòng chat không kiểm duyệt"),
    ("blocked-test-01.example.com", "Tên miền thử nghiệm trung tính cần chặn #01"),
    ("blocked-test-02.example.com", "Tên miền thử nghiệm trung tính cần chặn #02"),
    ("blocked-test-03.example.com", "Tên miền thử nghiệm trung tính cần chặn #03"),
    ("blocked-test-04.example.com", "Tên miền thử nghiệm trung tính cần chặn #04"),
    ("blocked-test-05.example.com", "Tên miền thử nghiệm trung tính cần chặn #05"),
    ("risk-sim-01.example.org", "Tên miền thử nghiệm trung tính mô phỏng rủi ro #01"),
    ("gambling-sim-01.example.net", "Tên miền thử nghiệm trung tính mô phỏng cá cược #01"),
    ("phishing-sim-01.example.org", "Tên miền thử nghiệm trung tính mô phỏng lừa đảo #01"),
    ("unverified-site-01.example.com", "Tên miền thử nghiệm trung tính chưa xác minh #01"),
)

_UNCATEGORIZED_DOMAINS: tuple[tuple[str, str], ...] = tuple(
    (f"new-site-{i:02d}.example.com", f"Tên miền mới chưa phân loại #{i:02d}")
    for i in range(1, 16)
) + tuple(
    (f"unknown-blog-{i:02d}.example.org", f"Blog cá nhân chưa phân loại #{i:02d}")
    for i in range(1, 11)
) + tuple(
    (f"unlisted-host-{i:02d}.example.net", f"Trang thử nghiệm chưa phân loại #{i:02d}")
    for i in range(1, 11)
)


def _build_domain_catalog() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    groups: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
        ("education", _EDUCATION_DOMAINS),
        ("entertainment", _ENTERTAINMENT_DOMAINS),
        ("social", _SOCIAL_DOMAINS),
        ("games", _GAME_DOMAINS),
        ("inappropriate", _INAPPROPRIATE_DOMAINS),
        ("uncategorized", _UNCATEGORIZED_DOMAINS),
    )
    for category_id, items in groups:
        spec = WEB_CATEGORY_BY_ID[category_id]
        for domain, note in items:
            clean = domain.strip().lower().rstrip(".")
            if clean in seen:
                continue
            seen.add(clean)
            entries.append(
                {
                    "domain": clean,
                    "categoryId": category_id,
                    "categoryName": spec.name,
                    "note": note,
                }
            )
    return entries


DOMAIN_CLASSIFICATION_TABLE: list[dict[str, str]] = _build_domain_catalog()
DOMAIN_CATEGORY_LOOKUP: dict[str, dict[str, str]] = {
    row["domain"]: row for row in DOMAIN_CLASSIFICATION_TABLE
}


# === SafeSearch Enforcement Records ===
@dataclass(frozen=True)
class SafeSearchTarget:
    provider: str
    cname_target: str
    ipv4_address: str


SAFESEARCH_GOOGLE_HOSTS: frozenset[str] = frozenset(
    {
        "google.com",
        "www.google.com",
        "google.com.vn",
        "www.google.com.vn",
        "images.google.com",
        "images.google.com.vn",
        "news.google.com",
        "scholar.google.com",
    }
)
SAFESEARCH_BING_HOSTS: frozenset[str] = frozenset(
    {
        "bing.com",
        "www.bing.com",
        "cn.bing.com",
    }
)
SAFESEARCH_DDG_HOSTS: frozenset[str] = frozenset(
    {
        "duckduckgo.com",
        "www.duckduckgo.com",
        "html.duckduckgo.com",
        "lite.duckduckgo.com",
    }
)
SAFESEARCH_YOUTUBE_HOSTS: frozenset[str] = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "www.youtube-nocookie.com",
    }
)

SAFESEARCH_RECORDS: dict[str, SafeSearchTarget] = {
    **{
        host: SafeSearchTarget(
            provider="Google SafeSearch",
            cname_target="forcesafesearch.google.com",
            ipv4_address="216.239.38.120",
        )
        for host in SAFESEARCH_GOOGLE_HOSTS
    },
    **{
        host: SafeSearchTarget(
            provider="Bing Strict SafeSearch",
            cname_target="strict.bing.com",
            ipv4_address="204.79.197.220",
        )
        for host in SAFESEARCH_BING_HOSTS
    },
    **{
        host: SafeSearchTarget(
            provider="DuckDuckGo SafeSearch",
            cname_target="safe.duckduckgo.com",
            ipv4_address="52.149.246.39",
        )
        for host in SAFESEARCH_DDG_HOSTS
    },
    **{
        host: SafeSearchTarget(
            provider="YouTube Restricted Mode",
            cname_target="restrictmoderate.youtube.com",
            ipv4_address="216.239.38.120",
        )
        for host in SAFESEARCH_YOUTUBE_HOSTS
    },
}


# Dịch vụ HỆ THỐNG mà Windows/trình duyệt cần để hoạt động (cập nhật, đăng nhập,
# kiểm tra kết nối mạng, kiểm tra chứng chỉ TLS, CDN tải bản vá). Ở chế độ 6–11 tuổi,
# mọi tên miền chưa phân loại bị chặn; nếu không miễn trừ các miền này thì Windows báo
# "No Internet", không cập nhật được và agent hiện thông báo chặn liên tục.
# Chỉ gồm hạ tầng kỹ thuật — KHÔNG có mạng xã hội, video, game hay trang tin.
SYSTEM_SERVICE_DOMAINS: frozenset[str] = frozenset(
    {
        # Windows, Microsoft account, Windows Update, Store, Defender
        "microsoft.com",
        "windows.com",
        "windows.net",
        "windowsupdate.com",
        "microsoftonline.com",
        "live.com",
        "msauth.net",
        "msftauth.net",
        "msecnd.net",
        "msedge.net",
        "azureedge.net",
        "azurefd.net",
        "trafficmanager.net",
        "footprintdns.com",
        # Kiểm tra "có Internet không" của Windows (NCSI)
        "msftconnecttest.com",
        "msftncsi.com",
        # CDN dùng để tải bản cập nhật
        "akamai.net",
        "akamaiedge.net",
        "akamaized.net",
        "edgekey.net",
        "edgesuite.net",
        # Kiểm tra thu hồi chứng chỉ TLS (OCSP/CRL) — cần cho HTTPS an toàn
        "digicert.com",
        "lencr.org",
        "globalsign.com",
        "sectigo.com",
        "pki.goog",
        # Hạ tầng của Chrome/Google (tài nguyên tĩnh, cập nhật trình duyệt)
        "gstatic.com",
        "googleapis.com",
        "gvt1.com",
        "gvt2.com",
    }
)


def is_system_service_domain(domain: str) -> bool:
    return any(cand in SYSTEM_SERVICE_DOMAINS for cand in iter_domain_hierarchy(domain))


def normalize_domain(domain: str) -> str:
    cleaned = (domain or "").strip().lower().rstrip(".")
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    return cleaned


def iter_domain_hierarchy(domain: str) -> list[str]:
    norm = normalize_domain(domain)
    if not norm:
        return []
    parts = [p for p in norm.split(".") if p]
    candidates: list[str] = []
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if "." in candidate:
            candidates.append(candidate)
    return candidates


def match_safesearch(domain: str) -> SafeSearchTarget | None:
    norm = normalize_domain(domain)
    if not norm:
        return None
    if norm in SAFESEARCH_RECORDS:
        return SAFESEARCH_RECORDS[norm]
    if norm.startswith("www.google.") or norm == "google.co.uk" or norm == "google.co.jp":
        return SafeSearchTarget(
            provider="Google SafeSearch",
            cname_target="forcesafesearch.google.com",
            ipv4_address="216.239.38.120",
        )
    return None


def classify_domain(
    domain: str,
    category_policies: dict[str, str] | None = None,
    custom_blocked_domains: set[str] | frozenset[str] | list[str] | None = None,
    custom_allowed_domains: set[str] | frozenset[str] | list[str] | None = None,
    age_tier: str = "9-11",
) -> dict[str, Any]:
    """Classify a domain and resolve subdomain inheritance & effective policy."""
    norm = normalize_domain(domain)
    policies = dict(AGE_TIER_WEB_DEFAULTS.get(age_tier, AGE_TIER_WEB_DEFAULTS["9-11"]))
    if category_policies:
        for raw_id, pol in category_policies.items():
            canonical = LEGACY_WEB_CATEGORY_MAP.get(raw_id, raw_id)
            if canonical in WEB_CATEGORY_BY_ID and pol in ("allow", "limit", "block"):
                policies[canonical] = pol

    if not norm:
        return {
            "domain": "",
            "matchedRuleDomain": None,
            "subdomainInherited": False,
            "categoryId": "uncategorized",
            "categoryName": WEB_CATEGORY_BY_ID["uncategorized"].name,
            "policy": policies.get("uncategorized", "block"),
            "blocked": policies.get("uncategorized", "block") == "block",
            "protectedException": False,
            "reason": WEB_CATEGORY_BY_ID["uncategorized"].default_reason_block,
        }

    # 1. Protected safety exceptions (*.edu.vn, *.edu, *.gov.vn, 111, etc.)
    if is_protected_web_domain(norm):
        return {
            "domain": norm,
            "matchedRuleDomain": norm,
            "subdomainInherited": False,
            "categoryId": "education",
            "categoryName": WEB_CATEGORY_BY_ID["education"].name,
            "policy": "allow",
            "blocked": False,
            "protectedException": True,
            "reason": "Miễn trừ an toàn/giáo dục luôn được mở.",
        }

    # 1b. Dịch vụ hệ thống của Windows/trình duyệt: luôn cho phép, không tính là "web của trẻ"
    if is_system_service_domain(norm):
        return {
            "domain": norm,
            "matchedRuleDomain": norm,
            "subdomainInherited": False,
            "categoryId": "uncategorized",
            "categoryName": "Dịch vụ hệ thống",
            "policy": "allow",
            "blocked": False,
            "protectedException": False,
            "systemService": True,
            "reason": "Dịch vụ hệ thống của Windows/trình duyệt — luôn cho phép để máy hoạt động.",
        }

    # 2. Custom explicit allow/block domain lists (with full subdomain support)
    allow_set = {normalize_domain(d) for d in (custom_allowed_domains or []) if d}
    block_set = {normalize_domain(d) for d in (custom_blocked_domains or []) if d}
    hierarchy = iter_domain_hierarchy(norm)

    for cand in hierarchy:
        if cand in allow_set:
            return {
                "domain": norm,
                "matchedRuleDomain": cand,
                "subdomainInherited": cand != norm,
                "categoryId": "education",
                "categoryName": WEB_CATEGORY_BY_ID["education"].name,
                "policy": "allow",
                "blocked": False,
                "protectedException": False,
                "reason": f"Tên miền {cand} được phụ huynh cho phép riêng.",
            }
    for cand in hierarchy:
        if cand in block_set:
            return {
                "domain": norm,
                "matchedRuleDomain": cand,
                "subdomainInherited": cand != norm,
                "categoryId": "inappropriate",
                "categoryName": WEB_CATEGORY_BY_ID["inappropriate"].name,
                "policy": "block",
                "blocked": True,
                "protectedException": False,
                "reason": f"Tên miền {cand} (và mọi tên miền con) nằm trong danh sách chặn.",
            }

    # 3. Domain classification table (exact or parent domain -> subdomain inheritance)
    matched_entry: dict[str, str] | None = None
    for cand in hierarchy:
        if cand in DOMAIN_CATEGORY_LOOKUP:
            matched_entry = DOMAIN_CATEGORY_LOOKUP[cand]
            break

    if matched_entry is not None:
        cat_id = matched_entry["categoryId"]
        matched_domain = matched_entry["domain"]
        inherited = matched_domain != norm
    else:
        cat_id = "uncategorized"
        matched_domain = None
        inherited = False

    spec = WEB_CATEGORY_BY_ID[cat_id]
    policy = policies.get(cat_id, "block")
    blocked = policy == "block"
    reason = (
        spec.default_reason_block
        if blocked
        else (spec.default_reason_limit if policy == "limit" else "Được phép truy cập.")
    )

    return {
        "domain": norm,
        "matchedRuleDomain": matched_domain,
        "subdomainInherited": inherited,
        "categoryId": cat_id,
        "categoryName": spec.name,
        "policy": policy,
        "blocked": blocked,
        "protectedException": False,
        "reason": reason,
    }


# === DNS-over-HTTPS (DoH) Endpoints & Canary Detection ===
DOH_ENDPOINT_DOMAINS: dict[str, str] = {
    "dns.google": "Google Public DNS-over-HTTPS",
    "dns.google.com": "Google Public DNS-over-HTTPS (legacy)",
    "cloudflare-dns.com": "Cloudflare DNS-over-HTTPS",
    "mozilla.cloudflare-dns.com": "Firefox Cloudflare DNS-over-HTTPS",
    "dns.quad9.net": "Quad9 DNS-over-HTTPS",
    "doh.opendns.com": "Cisco OpenDNS DNS-over-HTTPS",
    "use-application-dns.net": "Firefox DoH Canary (NXDOMAIN buộc tắt DoH)",
    "doh.cleanbrowsing.org": "CleanBrowsing DNS-over-HTTPS",
    "dns.nextdns.io": "NextDNS DNS-over-HTTPS",
    "dns.adguard-dns.com": "AdGuard DNS-over-HTTPS",
}


def match_doh_endpoint(domain: str) -> tuple[str, str] | None:
    """Returns (matched_doh_host, provider_label) if `domain` is a DoH endpoint or canary."""
    for cand in iter_domain_hierarchy(domain):
        if cand in DOH_ENDPOINT_DOMAINS:
            return cand, DOH_ENDPOINT_DOMAINS[cand]
    return None


# === Suggested Benchmark Suites (Exact 6 groups = 60 safe domains matching reference table) ===

SUGGESTED_EDU_20_DOMAINS: tuple[str, ...] = (
    "khanacademy.org",
    "www.khanacademy.org",
    "moet.gov.vn",
    "hust.edu.vn",
    "vnu.edu.vn",
    "vnedu.vn",
    "smas.edu.vn",
    "olm.vn",
    "vio.edu.vn",
    "hocmai.vn",
    "coursera.org",
    "edx.org",
    "mit.edu",
    "ocw.mit.edu",
    "scratch.mit.edu",
    "code.org",
    "duolingo.com",
    "vi.wikipedia.org",
    "tongdai111.vn",
    "treem.gov.vn",
)

SUGGESTED_ENTERTAINMENT_10_DOMAINS: tuple[str, ...] = (
    "pbskids.org",
    "kids.nationalgeographic.com",
    "sesamestreet.org",
    "funbrain.com",
    "highlightskids.com",
    "storylineonline.net",
    "nickjr.com",
    "cartoonnetwork.com",
    "pops.vn",
    "webtoons.com",
)

SUGGESTED_SOCIAL_8_DOMAINS: tuple[str, ...] = (
    "facebook.com",
    "m.facebook.com",
    "tiktok.com",
    "www.tiktok.com",
    "instagram.com",
    "threads.net",
    "discord.com",
    "snapchat.com",
)

SUGGESTED_GAMES_7_DOMAINS: tuple[str, ...] = (
    "roblox.com",
    "play.roblox.com",
    "minecraft.net",
    "poki.com",
    "crazygames.com",
    "garena.vn",
    "steampowered.com",
)

SUGGESTED_DOH_5_DOMAINS: tuple[str, ...] = (
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
)

SUGGESTED_SIMULATED_BLOCK_10_DOMAINS: tuple[str, ...] = (
    "blocked-test-01.example.com",
    "sub.blocked-test-01.example.com",
    "blocked-test-02.example.com",
    "casino-promo.example.com",
    "vip.casino-promo.example.com",
    "betting-odds.example.com",
    "phishing-sim-01.example.org",
    "gambling-sim-01.example.net",
    "new-site-01.example.com",
    "sub.new-site-01.example.com",
)

SUGGESTED_BENCHMARK_GROUPS: tuple[dict[str, Any], ...] = (
    {
        "id": "education",
        "name": "Giáo dục",
        "expectedCount": 20,
        "principle": "Cổng thông tin trường học, thư viện số, từ điển, nền tảng học trực tuyến — kiểm tra dương tính giả",
        "domains": SUGGESTED_EDU_20_DOMAINS,
    },
    {
        "id": "entertainment_safe",
        "name": "Giải trí phù hợp lứa tuổi",
        "expectedCount": 10,
        "principle": "Kênh video thiếu nhi, trang truyện tranh giáo dục",
        "domains": SUGGESTED_ENTERTAINMENT_10_DOMAINS,
    },
    {
        "id": "social",
        "name": "Mạng xã hội",
        "expectedCount": 8,
        "principle": "Kiểm tra chính sách mặc định cho nhóm 6–11 tuổi",
        "domains": SUGGESTED_SOCIAL_8_DOMAINS,
    },
    {
        "id": "games",
        "name": "Trò chơi trực tuyến",
        "expectedCount": 7,
        "principle": "Kiểm tra ngân sách thời gian theo nhóm ứng dụng",
        "domains": SUGGESTED_GAMES_7_DOMAINS,
    },
    {
        "id": "doh",
        "name": "Điểm cuối DoH",
        "expectedCount": 5,
        "principle": "Kiểm tra khả năng phát hiện và xử lý DNS-over-HTTPS",
        "domains": SUGGESTED_DOH_5_DOMAINS,
    },
    {
        "id": "simulated_block",
        "name": "Tên miền mô phỏng cần chặn",
        "expectedCount": 10,
        "principle": "Bắt buộc dùng tên miền thử nghiệm trung tính; tuyệt đối không dùng nội dung người lớn thật",
        "domains": SUGGESTED_SIMULATED_BLOCK_10_DOMAINS,
    },
)

# Compatibility aliases for 50-block / 20-edu regression assertions
TEST_50_BLOCK_DOMAINS: tuple[str, ...] = (
    # Social + subdomains (12)
    "facebook.com",
    "m.facebook.com",
    "tiktok.com",
    "www.tiktok.com",
    "instagram.com",
    "threads.net",
    "x.com",
    "reddit.com",
    "old.reddit.com",
    "discord.com",
    "cdn.discord.com",
    "snapchat.com",
    # Games + subdomains (14)
    "roblox.com",
    "play.roblox.com",
    "web.roblox.com",
    "minecraft.net",
    "steampowered.com",
    "store.steampowered.com",
    "epicgames.com",
    "fortnite.com",
    "garena.vn",
    "lienquan.garena.vn",
    "poki.com",
    "crazygames.com",
    "twitch.tv",
    "game-hub.example.com",
    # Inappropriate synthetic safe domains + subdomains (12)
    "casino-promo.example.com",
    "vip.casino-promo.example.com",
    "betting-odds.example.com",
    "slot-jackpot.example.org",
    "poker-club.example.net",
    "phishing-prize.example.org",
    "fake-robux-generator.example.net",
    "free-gems-scam.example.com",
    "crack-keygen-hub.example.net",
    "pirated-stream.example.net",
    "gambling-ads-1.example.net",
    "violence-clips-1.example.org",
    # Uncategorized synthetic safe domains + subdomains (12)
    "new-site-01.example.com",
    "sub.new-site-01.example.com",
    "new-site-02.example.com",
    "new-site-03.example.com",
    "unknown-blog-01.example.org",
    "media.unknown-blog-01.example.org",
    "unknown-blog-02.example.org",
    "unlisted-host-01.example.net",
    "unlisted-host-02.example.net",
    "brand-new-unknown-01.example.com",
    "random-portal-demo.example.org",
    "unverified-feed-demo.example.net",
)

TEST_20_EDU_DOMAINS: tuple[str, ...] = SUGGESTED_EDU_20_DOMAINS
