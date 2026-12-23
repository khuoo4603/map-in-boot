<%@ page contentType="text/html;charset=UTF-8" %>
<jsp:useBean id="fixtureBean" class="verification.bootcompatibility.JspFixtureBean" scope="request" />
<!doctype html>
<html lang="ko">
<head><meta charset="UTF-8"><title>호스트 JSP 확인</title></head>
<body>
<main id="host-marker">${marker}</main>
<span id="jsp-use-bean">${fixtureBean.marker}</span>
</body>
</html>
