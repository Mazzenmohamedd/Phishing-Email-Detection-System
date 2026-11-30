% Phishing Email Detection - Prolog Rules

% ---------------------------------------------------------------
% Indicator weights
% ---------------------------------------------------------------
indicator_weight(suspicious_sender, 2).
indicator_weight(auth_failure, 2).
indicator_weight(url_uses_ip, 3).
indicator_weight(dangerous_attachment, 3).
indicator_weight(contains_urgency, 1).

% An indicator that is not defined above is ignored (weight 0)
% instead of making the whole query fail.
indicator_score(Indicator, Weight) :-
    indicator_weight(Indicator, Weight), !.
indicator_score(_, 0).

% ---------------------------------------------------------------
% Total score
% ---------------------------------------------------------------
total_score([], 0).

total_score([Indicator | Rest], Total) :-
    indicator_score(Indicator, Weight),
    total_score(Rest, RestScore),
    Total is Weight + RestScore.

% ---------------------------------------------------------------
% Risk level (same names as the README: low / medium / high)
% ---------------------------------------------------------------
risk_level(Score, low) :-
    Score >= 0,
    Score =< 2.

risk_level(Score, medium) :-
    Score >= 3,
    Score =< 5.

risk_level(Score, high) :-
    Score >= 6.

% ---------------------------------------------------------------
% Reasons
% ---------------------------------------------------------------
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

% Unknown indicators are skipped.
explain_indicators([], []).

explain_indicators([Indicator | Rest], [Reason | Reasons]) :-
    indicator_reason(Indicator, Reason), !,
    explain_indicators(Rest, Reasons).

explain_indicators([_ | Rest], Reasons) :-
    explain_indicators(Rest, Reasons).

% ---------------------------------------------------------------
% Entry points. sort/2 removes duplicates, so an indicator is
% counted only once even if it is passed twice.
% ---------------------------------------------------------------
analyze_email(Indicators, Score, Risk) :-
    sort(Indicators, Unique),
    total_score(Unique, Score),
    risk_level(Score, Risk).

analyze_email_with_reasons(Indicators, Score, Risk, Reasons) :-
    sort(Indicators, Unique),
    total_score(Unique, Score),
    risk_level(Score, Risk),
    explain_indicators(Unique, Reasons).
