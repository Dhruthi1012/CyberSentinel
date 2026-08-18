from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    abort
)

from app.models import (
    db,
    SecurityEvent,
    Alert,
    Incident,
    User,
    DetectionRule
)

from app.services.ai_service import AIService
from app.services.incident_action_service import IncidentActionService


# ============================================================
# DASHBOARD BLUEPRINT
# ============================================================

dashboard_bp = Blueprint(
    "dashboard",
    __name__,
    url_prefix="/dashboard"
)


# ============================================================
# MAIN DASHBOARD
# ============================================================

@dashboard_bp.route("/")
def dashboard():

    search = request.args.get(
        "search",
        ""
    ).strip()

    severity = request.args.get(
        "severity",
        ""
    ).strip()

    status = request.args.get(
        "status",
        ""
    ).strip()


    # ========================================================
    # SECURITY EVENT METRICS
    # ========================================================

    total_events = SecurityEvent.query.count()


    # ========================================================
    # ALERT METRICS
    # ========================================================

    total_alerts = Alert.query.count()

    critical_alerts = Alert.query.filter_by(
        severity="CRITICAL"
    ).count()

    high_alerts = Alert.query.filter_by(
        severity="HIGH"
    ).count()

    medium_alerts = Alert.query.filter_by(
        severity="MEDIUM"
    ).count()

    low_alerts = Alert.query.filter_by(
        severity="LOW"
    ).count()

    open_alerts = Alert.query.filter_by(
        status="open"
    ).count()


    # ========================================================
    # INCIDENT METRICS
    # ========================================================

    total_incidents = Incident.query.count()

    open_incidents = Incident.query.filter_by(
        status="open"
    ).count()

    investigating_incidents = Incident.query.filter_by(
        status="investigating"
    ).count()

    contained_incidents = Incident.query.filter_by(
        status="contained"
    ).count()

    resolved_incidents = Incident.query.filter_by(
        status="resolved"
    ).count()


    # ========================================================
    # ALERT SEARCH / FILTER
    # ========================================================

    query = Alert.query

    if search:

        search_pattern = f"%{search}%"

        query = query.filter(
            db.or_(
                Alert.title.ilike(search_pattern),
                Alert.username.ilike(search_pattern),
                Alert.source_ip.ilike(search_pattern)
            )
        )

    if severity:

        query = query.filter_by(
            severity=severity
        )

    if status:

        query = query.filter_by(
            status=status
        )


    recent_alerts = query.order_by(
        Alert.id.desc()
    ).limit(50).all()


    # ========================================================
    # RECENT SECURITY EVENTS
    # ========================================================

    recent_events = SecurityEvent.query.order_by(
        SecurityEvent.timestamp.desc()
    ).limit(15).all()


    # ========================================================
    # RECENT CRITICAL ALERTS
    # ========================================================

    recent_critical_alerts = Alert.query.filter_by(
        severity="CRITICAL"
    ).order_by(
        Alert.id.desc()
    ).limit(5).all()


    # ========================================================
    # TOP SOURCE IPS
    # ========================================================

    ip_results = (
        db.session.query(
            Alert.source_ip,
            db.func.count(Alert.id).label("count")
        )
        .filter(
            Alert.source_ip.isnot(None)
        )
        .group_by(
            Alert.source_ip
        )
        .order_by(
            db.desc("count")
        )
        .limit(5)
        .all()
    )


    top_source_ips = [
        {
            "ip": row.source_ip,
            "count": row.count
        }
        for row in ip_results
    ]


    # ========================================================
    # MOST TARGETED USERS
    # ========================================================

    user_results = (
        db.session.query(
            Alert.username,
            db.func.count(Alert.id).label("count")
        )
        .filter(
            Alert.username.isnot(None)
        )
        .group_by(
            Alert.username
        )
        .order_by(
            db.desc("count")
        )
        .limit(5)
        .all()
    )


    top_targeted_users = [
        {
            "username": row.username,
            "count": row.count
        }
        for row in user_results
    ]


    # ========================================================
    # RENDER DASHBOARD
    # ========================================================

    return render_template(
        "dashboard.html",

        total_events=total_events,

        total_alerts=total_alerts,

        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        medium_alerts=medium_alerts,
        low_alerts=low_alerts,

        open_alerts=open_alerts,

        total_incidents=total_incidents,
        open_incidents=open_incidents,
        investigating_incidents=investigating_incidents,
        contained_incidents=contained_incidents,
        resolved_incidents=resolved_incidents,

        recent_alerts=recent_alerts,
        recent_events=recent_events,
        recent_critical_alerts=recent_critical_alerts,

        top_source_ips=top_source_ips,
        top_targeted_users=top_targeted_users,

        search=search,
        selected_severity=severity,
        selected_status=status
    )


# ============================================================
# ALERT DETAILS
# ============================================================

@dashboard_bp.route(
    "/alerts/<int:alert_id>"
)
def alert_details(alert_id):

    alert = Alert.query.get(
        alert_id
    )

    if not alert:
        abort(404)

    # IMPORTANT:
    # AI is NOT called here.
    #
    # This allows the Alert Details page to open
    # even when Ollama is unavailable or slow.

    return render_template(
        "alert_details.html",
        alert=alert,
        ai_analysis=None,
        ai_available=False
    )


# ============================================================
# ALERT AI ANALYSIS
# ============================================================

@dashboard_bp.route(
    "/alerts/<int:alert_id>/ai-analysis"
)
def alert_ai_analysis(alert_id):

    alert = Alert.query.get(
        alert_id
    )

    if not alert:
        abort(404)

    try:

        ai_service = AIService()

        # Check whether Ollama is available
        if not ai_service.is_available():

            return {
                "success": False,
                "available": False,
                "analysis": (
                    "AI analysis is currently unavailable. "
                    "Make sure Ollama is running."
                )
            }

        # Generate AI analysis
        analysis = ai_service.analyze_alert(
            alert
        )

        return {
            "success": True,
            "available": True,
            "analysis": analysis
        }

    except Exception:

        return {
            "success": False,
            "available": False,
            "analysis": (
                "AI analysis could not be generated. "
                "The security alert is still available "
                "for investigation."
            )
        }


# ============================================================
# INCIDENT LIST
# ============================================================

@dashboard_bp.route(
    "/incidents"
)
def incidents():

    incidents = Incident.query.order_by(
        Incident.id.desc()
    ).all()

    return render_template(
        "incidents.html",
        incidents=incidents
    )


# ============================================================
# INCIDENT DETAILS
# ============================================================

@dashboard_bp.route(
    "/incidents/<int:incident_id>"
)
def incident_details(incident_id):

    incident = Incident.query.get(
        incident_id
    )

    if not incident:
        abort(404)

    users = User.query.order_by(
        User.username
    ).all()

    ai_service = AIService()

    ai_available = ai_service.is_available()

    if ai_available:

        ai_analysis = ai_service.analyze_incident(
            incident
        )

    else:

        ai_analysis = (
            "AI incident analysis is currently unavailable. "
            "Make sure Ollama is running."
        )

    action_service = IncidentActionService()

    recommended_actions = (
        action_service.get_recommended_actions(
            incident
        )
    )

    return render_template(
        "incident_details.html",
        incident=incident,
        users=users,
        ai_analysis=ai_analysis,
        ai_available=ai_available,
        recommended_actions=recommended_actions
    )


# ============================================================
# INCIDENT TIMELINE
# ============================================================

@dashboard_bp.route(
    "/incidents/<int:incident_id>/timeline"
)
def incident_timeline(incident_id):

    incident = Incident.query.get(
        incident_id
    )

    if not incident:
        abort(404)

    usernames = {
        alert.username
        for alert in incident.alerts
        if alert.username
    }

    if usernames:

        events = SecurityEvent.query.filter(
            SecurityEvent.username.in_(
                usernames
            )
        ).order_by(
            SecurityEvent.timestamp.asc()
        ).all()

    else:

        events = []

    return render_template(
        "incident_timeline.html",
        incident=incident,
        events=events
    )


# ============================================================
# UPDATE INCIDENT STATUS
# ============================================================

@dashboard_bp.route(
    "/incidents/<int:incident_id>/status",
    methods=["POST"]
)
def update_incident_status(
    incident_id
):

    status = request.form.get(
        "status"
    )

    action_service = IncidentActionService()

    try:

        action_service.update_status(
            incident_id,
            status
        )

    except ValueError as error:

        abort(
            404,
            description=str(error)
        )

    return redirect(
        url_for(
            "dashboard.incident_details",
            incident_id=incident_id
        )
    )


# ============================================================
# INCIDENT RESPONSE ACTION
# ============================================================

@dashboard_bp.route(
    "/incidents/<int:incident_id>/action/<action>",
    methods=["POST"]
)
def incident_action(
    incident_id,
    action
):

    action_service = IncidentActionService()

    try:

        if action == "investigate":

            action_service.investigate(
                incident_id
            )

        elif action == "contain":

            action_service.contain(
                incident_id
            )

        elif action == "resolve":

            action_service.resolve(
                incident_id
            )

        elif action == "reopen":

            action_service.reopen(
                incident_id
            )

        else:

            abort(400)

    except ValueError as error:

        abort(
            404,
            description=str(error)
        )

    return redirect(
        url_for(
            "dashboard.incident_details",
            incident_id=incident_id
        )
    )


# ============================================================
# ASSIGN INCIDENT
# ============================================================

@dashboard_bp.route(
    "/incidents/<int:incident_id>/assign",
    methods=["POST"]
)
def assign_incident(
    incident_id
):

    user_id = request.form.get(
        "user_id"
    )

    action_service = IncidentActionService()

    try:

        action_service.assign_analyst(
            incident_id,
            int(user_id)
        )

    except (ValueError, TypeError) as error:

        abort(
            404,
            description=str(error)
        )

    return redirect(
        url_for(
            "dashboard.incident_details",
            incident_id=incident_id
        )
    )


# ============================================================
# DETECTION RULES
# ============================================================

@dashboard_bp.route(
    "/rules"
)
def detection_rules():

    rules = DetectionRule.query.order_by(
        DetectionRule.id.asc()
    ).all()

    return render_template(
        "detection_rules.html",
        rules=rules
    )


# ============================================================
# TOGGLE DETECTION RULE
# ============================================================

@dashboard_bp.route(
    "/rules/<int:rule_id>/toggle",
    methods=["POST"]
)
def toggle_detection_rule(
    rule_id
):

    rule = DetectionRule.query.get_or_404(
        rule_id
    )

    rule.enabled = not rule.enabled

    db.session.commit()

    return redirect(
        url_for(
            "dashboard.detection_rules"
        )
    )