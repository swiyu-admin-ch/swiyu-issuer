package ch.admin.bj.swiyu.issuer.infrastructure.web;

import lombok.experimental.UtilityClass;
import org.apache.commons.lang3.StringUtils;
import org.springframework.http.MediaType;

import java.util.List;

@UtilityClass
public class MediaTypeUtil {
    private static final MediaType CONTENT_TYPE_APPLICATION_JWT = MediaType.parseMediaType("application/jwt");

    public static boolean acceptsJsonResponse(String acceptHeader) {
        if (StringUtils.isEmpty(acceptHeader)) {
            // Receiver does not care and accepts everything
            return true;
        }
        List<MediaType> mediaTypes = MediaType.parseMediaTypes(acceptHeader);
        return mediaTypes.stream().anyMatch(m -> isApplicationJson(m) || isWildcard(m));
    }

    public static boolean acceptsJWTResponse(String acceptHeader) {
        if (StringUtils.isEmpty(acceptHeader)) {
            return false;
        }
        List<MediaType> mediaTypes = MediaType.parseMediaTypes(acceptHeader);
        return mediaTypes.stream().anyMatch(m -> isApplicationJwt(m) || isWildcard(m));
    }

    private static boolean isApplicationJson(MediaType m) {
        return m.equalsTypeAndSubtype(MediaType.APPLICATION_JSON) && m.getQualityValue() != 0;
    }

    private static boolean isApplicationJwt(MediaType m) {
        return m.equalsTypeAndSubtype(CONTENT_TYPE_APPLICATION_JWT) && m.getQualityValue() != 0;
    }

    private static boolean isWildcard(MediaType m) {
        return m.equalsTypeAndSubtype(MediaType.ALL) && m.getQualityValue() != 0;
    }
}
