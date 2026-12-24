<%-- <jsp:useBean id="jspCommentFake" class="java.util.Date" /> do-not-export-jsp-body-c5 do-not-export-jsp-body-c6 --%>
<!-- <jsp:useBean id="htmlCommentFake" class="java.util.Date" /> -->
<% String ignoredMarkup = "<jsp:useBean id='scriptletFake' class='java.util.Date' />"; %>
<jsp:useBean id="dynamicClassBean" class="${dynamicClass}" type="java.lang.Object" scope="request" />
<jsp:useBean id="pageBean" class="java.util.Date" />
<jsp:useBean id="requestBean" class="java.util.Date" scope="request" />
<jsp:useBean id="sessionBean" class="java.util.Date" scope="session" />
<jsp:useBean id="applicationBean" class="java.util.Date" scope="application" />
<jsp:useBean id="lookupOnly" type="java.lang.CharSequence" scope="page" />
<jsp:include page="fixture-detail.jsp" />
<%@ include file="fixture-detail.jsp" %>
<jsp:include page="${dynamicJspPath}" />
<jsp:forward page="/WEB-INF/jsp/fixture-detail.jsp" />
