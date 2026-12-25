package vpn.zerotrust.app

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// Palette matches the 0trust web design system (web/index.html :root vars):
//   --bg #0c0c0a   --ink #f4ede0    --amber #d4a574
//   --terra #c44536    --moss #7d8f5a    --line #2a2820
val ZT_Bg     = Color(0xFF0C0C0A)
val ZT_BgElev = Color(0xFF131310)
val ZT_Raised = Color(0xFF1E1D19)
val ZT_Land   = Color(0xFF1A1915)
val ZT_Host   = Color(0xFF322C22)
val ZT_Ink    = Color(0xFFF4EDE0)
val ZT_InkDim = Color(0xFFA8A094)
val ZT_InkFnt = Color(0xFF8C8477)   // 5.2:1 on ZT_Bg, the quietest text allowed
val ZT_Line   = Color(0xFF2A2820)
val ZT_Amber  = Color(0xFFD4A574)
val ZT_Terra  = Color(0xFFC44536)
val ZT_Moss   = Color(0xFF7D8F5A)
// Text versions: the brand values are under 4.5:1 on ZT_Bg at small sizes.
val ZT_TerraText = Color(0xFFE07A6B)
val ZT_MossText  = Color(0xFF9DB073)

private val ZeroTrustDarkColors = darkColorScheme(
    primary           = ZT_Amber,
    onPrimary         = ZT_Bg,
    primaryContainer  = ZT_BgElev,
    onPrimaryContainer = ZT_Ink,

    secondary         = ZT_Moss,
    onSecondary       = ZT_Bg,
    tertiary          = ZT_Terra,
    onTertiary        = ZT_Ink,

    background        = ZT_Bg,
    onBackground      = ZT_Ink,
    surface           = ZT_BgElev,
    onSurface         = ZT_Ink,
    surfaceVariant    = ZT_Raised,
    surfaceTint       = ZT_BgElev,
    onSurfaceVariant  = ZT_InkDim,

    outline           = ZT_InkFnt,
    outlineVariant    = ZT_Line,
    error             = ZT_Terra,
)

// The brand faces, bundled in res/font. All three are SIL Open Font License
// 1.1 and unmodified; mobile/ios/0trust/Resources/FONTS.md records upstreams.
val ZT_Sans = FontFamily(
    Font(R.font.ibm_plex_sans_regular, FontWeight.Normal),
    Font(R.font.ibm_plex_sans_medium, FontWeight.Medium),
)
val ZT_Serif = FontFamily(Font(R.font.instrument_serif_regular))
val ZT_Mono = FontFamily(
    Font(R.font.jetbrains_mono_regular, FontWeight.Normal),
    Font(R.font.jetbrains_mono_bold, FontWeight.Bold),
)

// Hierarchy comes from size and colour. Two weights, sentence case, and the
// serif only at display sizes.
private val ZeroTrustTypography = androidx.compose.material3.Typography().let { base ->
    fun TextStyle.sans() = copy(fontFamily = ZT_Sans, letterSpacing = 0.sp)
    base.copy(
        displayLarge = TextStyle(
            fontFamily = ZT_Serif, fontSize = 44.sp, lineHeight = 48.sp,
            letterSpacing = (-0.4).sp,
        ),
        headlineMedium = TextStyle(
            fontFamily = ZT_Serif, fontSize = 34.sp, lineHeight = 38.sp,
        ),
        headlineSmall = TextStyle(
            fontFamily = ZT_Serif, fontSize = 26.sp, lineHeight = 30.sp,
        ),
        titleMedium = TextStyle(
            fontFamily = ZT_Sans, fontWeight = FontWeight.Medium,
            fontSize = 15.sp, lineHeight = 20.sp,
        ),
        bodyLarge = base.bodyLarge.sans().copy(fontSize = 15.sp, lineHeight = 22.sp),
        bodyMedium = base.bodyMedium.sans().copy(fontSize = 14.sp, lineHeight = 20.sp),
        bodySmall = base.bodySmall.sans().copy(fontSize = 13.sp, lineHeight = 18.sp),
        labelLarge = base.labelLarge.sans().copy(fontWeight = FontWeight.Medium, fontSize = 15.sp),
        labelMedium = base.labelMedium.sans(),
        labelSmall = base.labelSmall.sans(),
    )
}

@Composable
fun ZeroTrustTheme(content: @Composable () -> Unit) {
    // Always dark — 0trust is a dark-only product
    MaterialTheme(
        colorScheme = ZeroTrustDarkColors,
        typography  = ZeroTrustTypography,
        content     = content,
    )
}
