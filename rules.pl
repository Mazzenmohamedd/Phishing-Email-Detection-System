
% Phishing Email Detection - Prolog Rules

% Indicator weights
indicator_weight(suspicious_sender, 2).
indicator_weight(auth_failure, 2).
indicator_weight(url_uses_ip, 3).
indicator_weight(dangerous_attachment, 3).
indicator_weight(contains_urgency, 1).

% Calculate the total score
total_score([], 0).

total_score([Indicator | Rest], Total) :-
    indicator_weight(Indicator, Weight),
    total_score(Rest, RestScore),
    Total is Weight + RestScore.

% Classify the email according to its score
risk_level(Score, low_risk) :-
    Score >= 0,
    Score =< 2.

risk_level(Score, suspicious) :-
    Score >= 3,
    Score =< 5.

risk_level(Score, high_risk) :-
    Score >= 6.

% Analyze an email
analyze_email(Indicators, Score, Risk) :-
    total_score(Indicators, Score),
    risk_level(Score, Risk).

% Explain why an email received its risk score

indicator_reason(suspicious_sender,
    'The sender address is suspicious').

indicator_reason(auth_failure,
    'Email authentication failed').

indicator_reason(url_uses_ip,
    'The URL uses an IP address').

indicator_reason(dangerous_attachment,
    'The email contains a dangerous attachment').

indicator_reason(contains_urgency,
    'The email contains urgent language').

% Return the reasons for detected indicators
explain_indicators([], []).

explain_indicators([Indicator | Rest], [Reason | Reasons]) :-
    indicator_reason(Indicator, Reason),
    explain_indicators(Rest, Reasons).

% Analyze an email and return its score, risk level, and reasons

analyze_email_with_reasons(Indicators, Score, Risk, Reasons) :-
    total_score(Indicators, Score),
    risk_level(Score, Risk),
    explain_indicators(Indicators, Reasons).


